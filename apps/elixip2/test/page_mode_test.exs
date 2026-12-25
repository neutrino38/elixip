defmodule SIP.Test.PageMode do
  @moduledoc """
  Page-mode messaging verbs (docs/design/chat-basic-plan.md, C3): a scenario
  answers the MESSAGE that created it (`reply_message/2`) and sends one that
  belongs to no dialog (`send_page/4`), whose answer comes back as a
  `{:page, …}` outcome.

  Everything goes through `SIP.Test.Transport.Mockup`: a `;unittest=loop` peer
  turns every MESSAGE the stack sends into an inbound one, so a UAC scenario and
  a UAS scenario page each other inside one VM.
  """
  use ExUnit.Case, async: false

  alias SIP.Scenario.SequenceDiagram
  alias SIP.Test.Transport.Mockup

  @test_name :page_mode_test

  # ── Fixtures ────────────────────────────────────────────────────────────────

  defmodule Loopback do
    @moduledoc """
    The far end as the local stack itself: a MESSAGE sent here comes back in as
    a new inbound request, and the answer to that one goes back out as the
    answer to the first. Call-ID and branch are redrawn on the way in, or the
    inbound transaction and dialog would be taken for the outbound ones.
    """
    use SIP.Test.Peer

    @impl true
    def on_request(%{method: :MESSAGE} = req, state) do
      callid = "loop-" <> req.callid
      branch = SIP.Msg.Ops.generate_branch_value()
      via = Enum.map(req.via, &Regex.replace(~r/branch=[^;,\s]+/, &1, "branch=" <> branch))
      {[{:inject, %{req | callid: callid, via: via}, 0}], Map.put(state, callid, req)}
    end

    def on_request(req, state), do: default_request(req, state)

    @impl true
    def on_response(%{callid: callid} = rsp, state) do
      case Map.get(state, callid) do
        %{} = orig when rsp.response >= 200 ->
          back = %{rsp | callid: orig.callid, via: orig.via, from: orig.from, cseq: orig.cseq}
          {[{:inject, back, 0}], Map.delete(state, callid)}

        _provisional_or_unknown ->
          {[], state}
      end
    end
  end

  defmodule Recipient do
    @moduledoc "A device that accepts every MESSAGE with a 200."
    use SIP.Test.Peer

    @impl true
    def on_request(%{method: :MESSAGE} = req, state), do: {[reply(req, 200, "OK", [], 0)], state}
    def on_request(req, state), do: default_request(req, state)
  end

  defmodule ChatUAS do
    @moduledoc "One instance of the registered scenario per inbound out-of-dialog MESSAGE."
    @behaviour SIP.Session.Chat

    def serve(module) do
      :persistent_term.put({__MODULE__, :scenario}, module)
      :ok = SIP.Session.ConfigRegistry.set_chat_processing_module(__MODULE__)
    end

    @impl true
    def on_message(dialog_pid, req, _transaction_id) do
      module = :persistent_term.get({__MODULE__, :scenario})

      {pid, _ref} =
        SIP.Scenario.Runner.spawn_uas_instance(module,
          dialog_pid: dialog_pid,
          inbound_request: req
        )

      send(:page_mode_test, {:instance, inspect(pid)})
      {:accept, pid}
    end
  end

  defmodule Pager do
    @moduledoc false
    use SIP.Scenario
    config(username: "alice", domain: "unit.test")

    state initial_state do
      send_page("sip:bot@unit.test;unittest=loop", "hello bot", "text/plain",
        headers: [{"Subject", "greetings"}]
      )

      goto(wait_answer)
    end

    state wait_answer do
      on_events do
        {:page, :answered, %{code: 202}} -> scenario_success("delivered")
        {:page, :answered, %{code: code}} -> scenario_failure("answered #{code}")
        {:page, :failed, %{reason: reason}} -> scenario_failure("failed #{inspect(reason)}")
      after
        5_000 -> scenario_failure("no answer")
      end
    end
  end

  defmodule Bot do
    @moduledoc false
    use SIP.Scenario
    uas(:message)

    state initial_state do
      goto(wait_message)
    end

    state wait_message do
      on_events do
        {:MESSAGE, req, _trans, _dlg} ->
          send(:page_mode_test, {:bot_got, req})
          reply_message(202)
          scenario_success("answered")
      after
        5_000 -> scenario_failure("no MESSAGE")
      end
    end
  end

  # Answers the MESSAGE, then carries it on to Carol. `debug: true` keeps a
  # journal, written as a sequence diagram when the instance ends.
  defmodule Forwarder do
    @moduledoc false
    use SIP.Scenario
    uas(:message)
    config(domain: "unit.test", debug: true)

    state initial_state do
      goto(wait_message)
    end

    state wait_message do
      on_events do
        {:MESSAGE, _req, _trans, _dlg} ->
          reply_message(202)
          send_page("sip:carol@unit.test;unittest=carol", last_uas_req())
          goto(wait_delivery)
      after
        5_000 -> scenario_failure("no MESSAGE")
      end
    end

    state wait_delivery do
      on_events do
        {:page, :answered, %{code: code}} ->
          send(:page_mode_test, {:forwarded, code})
          scenario_success("forwarded")

        {:page, :failed, %{reason: reason}} ->
          send(:page_mode_test, {:forward_failed, reason})
          scenario_failure("not forwarded")
      after
        5_000 -> scenario_failure("no answer from carol")
      end
    end
  end

  # The HIGH-06 relay: the instance knows who it proved (assert_identity, the
  # digest verdict's stand-in here) and carries the MESSAGE on. What the peer
  # asserted about itself must not survive the leg.
  defmodule PaiForwarder do
    @moduledoc false
    use SIP.Scenario
    uas(:message)
    config(domain: "unit.test")

    state initial_state do
      goto(wait_message)
    end

    state wait_message do
      on_events do
        {:MESSAGE, _req, _trans, _dlg} ->
          assert_identity(%{user: "alice", realm: "unit.test"})
          reply_message(202)
          send_page("sip:carol@unit.test;unittest=carol", last_uas_req())
          goto(wait_delivery)
      after
        5_000 -> scenario_failure("no MESSAGE")
      end
    end

    state wait_delivery do
      on_events do
        {:page, :answered, %{code: _code}} -> scenario_success("forwarded")
        {:page, :failed, %{reason: _reason}} -> scenario_failure("not forwarded")
      after
        5_000 -> scenario_failure("no answer from carol")
      end
    end
  end

  # The trust path: the script decided the peer is trusted, so its assertion
  # becomes what the node re-asserts — with no incident, because nothing was
  # dropped.
  defmodule TrustedPaiForwarder do
    @moduledoc false
    use SIP.Scenario
    uas(:message)
    config(domain: "unit.test")

    state initial_state do
      goto(wait_message)
    end

    state wait_message do
      on_events do
        {:MESSAGE, _req, _trans, _dlg} ->
          trust_asserted_identity(last_uas_req())
          reply_message(202)
          send_page("sip:carol@unit.test;unittest=carol", last_uas_req())
          goto(wait_delivery)
      after
        5_000 -> scenario_failure("no MESSAGE")
      end
    end

    state wait_delivery do
      on_events do
        {:page, :answered, %{code: _code}} -> scenario_success("forwarded")
        {:page, :failed, %{reason: _reason}} -> scenario_failure("not forwarded")
      after
        5_000 -> scenario_failure("no answer from carol")
      end
    end
  end

  defmodule ConversationUAS do
    @moduledoc """
    What kelixip's `Kelix.InstancePool` does for a conversation, reduced to one:
    every MESSAGE goes to the live instance, the first one starts it.
    """
    @behaviour SIP.Session.Chat

    def serve(module) do
      :persistent_term.put({__MODULE__, :scenario}, module)
      :persistent_term.put({__MODULE__, :live}, nil)
      :ok = SIP.Session.ConfigRegistry.set_chat_processing_module(__MODULE__)
    end

    @impl true
    def on_message(dialog_pid, req, _transaction_id) do
      case :persistent_term.get({__MODULE__, :live}) do
        pid when is_pid(pid) ->
          {:accept, pid}

        nil ->
          {pid, _ref} =
            SIP.Scenario.Runner.spawn_uas_instance(
              :persistent_term.get({__MODULE__, :scenario}),
              dialog_pid: dialog_pid,
              inbound_request: req
            )

          :persistent_term.put({__MODULE__, :live}, pid)
          send(:page_mode_test, {:instance, inspect(pid)})
          {:accept, pid}
      end
    end
  end

  # One instance for a conversation: answers every MESSAGE, and ends only when
  # it is told the conversation went idle — on the clause the SIP host injects.
  defmodule Talker do
    @moduledoc false
    use SIP.Scenario
    uas(:message)
    config(domain: "unit.test", debug: true)

    state initial_state do
      goto(talking)
    end

    state talking do
      on_events do
        {:MESSAGE, req, _trans, dlg} ->
          reply_message(200)
          send(:page_mode_test, {:talker_got, req.callid, dlg})
          stay("message")

        {:dialog_terminated, _dlg, _reason} ->
          send(:page_mode_test, :talker_saw_dialog_end)
          stay("dialog end")
      after
        10_000 -> scenario_failure("never went idle")
      end
    end
  end

  setup_all do
    SIP.Test.AppEnv.preserve_proxy()
    SIP.Test.AppEnv.preserve([:sequence_output])
    :ok = SIP.Scenario.start_stack()
    Application.put_env(:elixip2, :proxyusesrv, false)
    :ok
  end

  setup do
    Process.register(self(), @test_name)
    Application.delete_env(:elixip2, :sequence_output)
    :ok
  end

  # ── page_request/2 ──────────────────────────────────────────────────────────

  describe "SIP.MsgTemplate.page_request/2" do
    setup do
      {:ok, received} = SIPMsg.parse(inbound_wire(), fn _, _, _, _ -> :ok end)
      %{received: received}
    end

    test "rebuilds: identities, content and allowlisted headers, nothing of the transaction",
         %{received: received} do
      req = SIP.MsgTemplate.page_request(received, ruri: "sip:bob@10.0.0.9:5070")
      out = SIPMsg.serialize(%{req | callid: "new-call"} |> Map.put(:cseq, [1, :MESSAGE]))

      assert req.method == :MESSAGE
      assert to_string(req.ruri) == "sip:bob@10.0.0.9:5070"
      assert req.from.userpart == "alice"
      refute Map.has_key?(req.from.hparams, "tag")
      refute Map.has_key?(req.to.hparams, "tag")
      assert req.to.userpart == "bob"
      assert req.body == "Rendez-vous jeudi"
      assert req.contenttype == "text/plain;charset=UTF-8"

      refute Map.has_key?(req, :via)
      refute Map.has_key?(req, :route)
      refute Map.has_key?(req, :contact)
      refute Map.has_key?(req, :cseq)
      assert req.callid == nil

      assert out =~ "Subject: jeudi"
      assert out =~ "Conversation-ID: conv-42"
      refute out =~ "X-Private"
      refute out =~ "old-call-id"
    end

    test "writes the arrival time as a Date header", %{received: received} do
      {:ok, at, 0} = DateTime.from_iso8601("2026-09-29T14:05:09Z")
      req = SIP.MsgTemplate.page_request(received, date: at)
      assert req["Date"] == "Tue, 29 Sep 2026 14:05:09 GMT"
    end

    test "composes from a bare map, addressed to its To" do
      req =
        SIP.MsgTemplate.page_request(%{
          from: "sip:alice@unit.test",
          to: "sip:bob@unit.test",
          contenttype: "text/plain",
          body: "hi"
        })

      assert to_string(req.ruri) == "sip:bob@unit.test"
      assert req.contentlength == 2
      refute Map.has_key?(req, "Date")
    end

    # HIGH-06: a P-Asserted-Identity of the source is a claim by a peer we did
    # not authenticate as that identity; carrying it over would launder it into
    # an assertion signed by this node. Only the proven one goes out.
    test "a P-Asserted-Identity of the source never crosses; :asserted_identity writes the proven one" do
      {:ok, received} = SIPMsg.parse(inbound_wire(), fn _, _, _, _ -> :ok end)
      forged = Map.put(received, "P-Asserted-Identity", "\"Bob\" <sip:bob@evil.example>")

      bare = SIP.MsgTemplate.page_request(forged, ruri: "sip:bob@10.0.0.9:5070")

      refute Enum.any?(bare, fn
               {name, _value} when is_binary(name) ->
                 String.downcase(name) == "p-asserted-identity"

               _other ->
                 false
             end),
             "the forged assertion crossed into the rebuilt page"

      {:ok, proven} = SIP.Uri.parse("sip:alice@unit.test")

      asserted =
        SIP.MsgTemplate.page_request(forged,
          ruri: "sip:bob@10.0.0.9:5070",
          asserted_identity: proven
        )

      assert asserted["P-Asserted-Identity"] == "<sip:alice@unit.test>"

      # Without a proven identity, the page asserts no one at all.
      plain = SIP.MsgTemplate.page_request(received, ruri: "sip:bob@unit.test")

      refute Enum.any?(plain, fn
               {name, _value} when is_binary(name) ->
                 String.downcase(name) == "p-asserted-identity"

               _other ->
                 false
             end)
    end
  end

  # ── The verbs, end to end ───────────────────────────────────────────────────

  test "a UAC scenario pages a UAS scenario, which answers it" do
    loop = Mockup.instance!("sip:mockup@unit.test;unittest=loop")
    :ok = Mockup.set_peer(loop, Loopback)
    ChatUAS.serve(Bot)

    assert Pager.run(false) == :ok

    assert_receive {:bot_got, req}, 1_000
    assert SIP.Msg.Ops.body_string(req) == "hello bot"
    assert SIP.Msg.Ops.from_username(req) == "alice"
    assert SIP.Msg.Ops.message_kind(req) == :im
    # the flow a conversation is keyed on (C3c) is stamped on the way in
    assert {"UDP", ip, port} = SIP.Msg.Ops.source_flow(req)
    assert is_tuple(ip) and is_integer(port)
    assert Enum.any?(req, fn {k, v} -> k == "Subject" and v == "greetings" end)
  end

  test "a UAS scenario carries the MESSAGE it answered on, rebuilt" do
    carol = Mockup.instance!("sip:mockup@unit.test;unittest=carol")
    :ok = Mockup.set_peer(carol, Recipient)
    :ok = Mockup.attach_probe(carol)
    ChatUAS.serve(Forwarder)

    callid = inject_message("fwd")
    assert await_response(callid).response == 202
    assert_receive {:instance, instance}, 1_000

    assert_receive {:sip_mockup, {:request_sent, :MESSAGE, out}}, 2_000
    assert_receive {:forwarded, 200}, 2_000

    # The sender's identity, a transaction of its own.
    assert SIP.Msg.Ops.from_username(out) == "alice"
    assert SIP.Msg.Ops.to_username(out) == "fwd"
    assert out.ruri.userpart == "carol"
    assert out.callid != callid
    assert [_seq, :MESSAGE] = out.cseq
    assert out.cseq != [77, :MESSAGE]
    refute Map.has_key?(out, :route)
    refute Enum.any?(out.via, &String.contains?(&1, "z9hG4bKinjected"))
    assert SIP.Msg.Ops.body_string(out) == "Rendez-vous jeudi"
    assert Enum.any?(out, fn {k, v} -> k == "Subject" and v == "jeudi" end)
    refute Enum.any?(out, fn {k, _v} -> k == "X-Private" end)

    # The journal holds both transactions, the text in neither.
    path = SequenceDiagram.filename(%{scenario: inspect(Forwarder), pid: instance})
    on_exit(fn -> File.rm(path) end)
    content = read_journal(path)

    assert content =~ ~r/-> local : \+\d+ms MESSAGE #77/
    assert content =~ ~r/local --> \w+ : \+\d+ms 202 [^\/]*\/ 77 MESSAGE/
    assert content =~ ~r/local -> \w+ : \+\d+ms MESSAGE #\d+/
    assert content =~ ~r/\w+ --> local : \+\d+ms 200 OK \/ \d+ MESSAGE/
    refute content =~ "Rendez-vous"
  end

  test "a page whose request cannot leave is reported as failed" do
    defmodule Unroutable do
      @moduledoc false
      use SIP.Scenario
      config(username: "alice", domain: "unit.test")

      state initial_state do
        send_page("sip:nobody@unresolvable.invalid", "x", "text/plain")
        goto(wait_answer)
      end

      state wait_answer do
        on_events do
          {:page, :failed, %{to: to}} ->
            send(:page_mode_test, {:failed_to, to})
            scenario_success("failed")

          {:page, :answered, %{code: code}} ->
            send(:page_mode_test, {:answered, code})
            scenario_success("answered")
        after
          40_000 -> scenario_failure("no outcome")
        end
      end
    end

    assert Unroutable.run(false) == :ok

    receive do
      {:failed_to, to} -> assert to == "sip:nobody@unresolvable.invalid"
      # A resolver that answers but a destination that does not: RFC 3261
      # §8.1.3.1 reports it as a 503 (or a 408 on timeout).
      {:answered, code} -> assert code in [408, 503]
    after
      1_000 -> flunk("no outcome reported")
    end
  end

  # ── HIGH-06: an asserted identity across the relay leg ──────────────────────

  defp pai_keys(req) do
    for {name, _value} when is_binary(name) <- req,
        String.downcase(name) == "p-asserted-identity",
        do: name
  end

  test "a forged P-Asserted-Identity never crosses the relay leg, and its drop is one incident" do
    SIP.Test.SecuritySink.install()
    carol = Mockup.instance!("sip:mockup@unit.test;unittest=carol")
    :ok = Mockup.set_peer(carol, Recipient)
    :ok = Mockup.attach_probe(carol)
    ChatUAS.serve(PaiForwarder)

    callid = inject_message("fwd", "\"Bob\" <sip:bob@evil.example>")
    assert await_response(callid).response == 202

    assert_receive {:sip_mockup, {:request_sent, :MESSAGE, out}}, 2_000

    # HIGH-06, source → flow → sink: alice authenticated (From: alice, the
    # instance's proven identity), bob asserted by the peer alone. The page
    # that leaves carries alice's proven identity and not bob's claim —
    # exactly one P-Asserted-Identity, this node's, never the peer's spelling.
    assert length(pai_keys(out)) == 1
    assert out["P-Asserted-Identity"] == "<sip:alice@unit.test>"
    refute out["P-Asserted-Identity"] =~ "bob"

    assert_receive {:incident, incident}, 1_000
    assert incident.type == :auth_failure
    assert incident.reason == :asserted_identity_dropped
    assert incident.method == :MESSAGE
    assert incident.user == "alice"
    assert incident.realm == "unit.test"
  end

  test "a peer the script trusts keeps its assertion, and no incident is reported" do
    SIP.Test.SecuritySink.install()
    carol = Mockup.instance!("sip:mockup@unit.test;unittest=carol")
    :ok = Mockup.set_peer(carol, Recipient)
    :ok = Mockup.attach_probe(carol)
    ChatUAS.serve(TrustedPaiForwarder)

    callid = inject_message("fwd", "\"Bob\" <sip:bob@unit.test>")
    assert await_response(callid).response == 202

    assert_receive {:sip_mockup, {:request_sent, :MESSAGE, out}}, 2_000

    # The trusted peer's assertion became the node's own, by the script's
    # decision — the same identity, so nothing was dropped and nothing is
    # reported.
    assert out["P-Asserted-Identity"] == "\"Bob\" <sip:bob@unit.test>"

    refute_receive {:incident, _}, 300
  end

  # ── Conversations (C3b) ─────────────────────────────────────────────────────

  test "one instance serves a conversation: each MESSAGE answered on its own dialog" do
    ConversationUAS.serve(Talker)

    first = inject_message("talk")
    assert await_response(first).response == 200
    assert_receive {:instance, instance}, 1_000
    assert_receive {:talker_got, ^first, dlg1}, 1_000

    second = inject_message("talk")
    assert await_response(second).response == 200
    assert_receive {:talker_got, ^second, dlg2}, 1_000
    refute dlg1 == dlg2

    # The page's dialog ending says nothing to the conversation.
    GenServer.stop(dlg1)
    refute_receive :talker_saw_dialog_end, 300

    # Idle: the injected clause ends the conversation, successfully — and its
    # journal holds both MESSAGEs and both answers, the text in none.
    path = SequenceDiagram.filename(%{scenario: inspect(Talker), pid: instance})
    on_exit(fn -> File.rm(path) end)
    send(:persistent_term.get({ConversationUAS, :live}), {:conversation, :idle})
    content = read_journal(path)

    assert length(Regex.scan(~r/-> local : \+\d+ms MESSAGE #77/, content)) == 2
    assert length(Regex.scan(~r/local --> \w+ : \+\d+ms 200 [^\/]*\/ 77 MESSAGE/, content)) == 2
    refute content =~ "Rendez-vous"
  end

  describe "hibernate/1 (C3d)" do
    test "outside a conversation it refuses, as a failure" do
      ctx = %SIP.Context{}

      assert {:terminal, :failure, {:hibernate, :not_a_conversation}, :sip, ^ctx} =
               SIP.Session.Page.do_hibernate(ctx, [resume: :later], :sip)
    end

    test "a value that would not wake is refused before anything is asked" do
      ctx =
        %SIP.Context{parent_pid: self()}
        |> SIP.Context.appdata_set(:conversation, {:a, :key})
        |> SIP.Context.appdata_set(:step, [1, %{deep: {self()}}])

      assert {:terminal, :failure, {:hibernate, {:not_plain_data, :step}}, nil, _} =
               SIP.Session.Page.do_hibernate(ctx, [resume: :later, keep: [:step]], nil)

      refute_received {:"$gen_call", _, _}
    end

    test "kept plain data goes to the parent, which answers the TTL" do
      parent =
        spawn(fn ->
          receive do
            {:"$gen_call", from, {:conversation, :hibernate, _pid, snapshot}} ->
              GenServer.reply(from, {:ok, 42})
              send(:page_mode_test, {:snapshot, snapshot})
          end
        end)

      ctx =
        %SIP.Context{parent_pid: parent}
        |> SIP.Context.appdata_set(:conversation, {:a, :key})
        |> SIP.Context.appdata_set(:step, %{n: 3})

      assert {:terminal, :success, "hibernated for 42 s", nil, _} =
               SIP.Session.Page.do_hibernate(ctx, [resume: :later, keep: [:step], ttl: 99], nil)

      assert_receive {:snapshot, %{resume: :later, data: %{step: %{n: 3}}, ttl: 99}}
    end
  end

  # ── Helpers ─────────────────────────────────────────────────────────────────

  defp inbound_wire(user \\ "bob", pai \\ nil) do
    body = "Rendez-vous jeudi"
    pai_line = if pai, do: "P-Asserted-Identity: #{pai}\r\n", else: ""

    "MESSAGE sip:#{user}@unit.test SIP/2.0\r\n" <>
      "Via: SIP/2.0/UDP 82.184.8.2:53936;branch=z9hG4bKinjected1\r\n" <>
      "Route: <sip:proxy.unit.test;lr>\r\n" <>
      "Max-Forwards: 69\r\n" <>
      "From: <sip:alice@unit.test>;tag=a1b2c3\r\n" <>
      "To: <sip:#{user}@unit.test>\r\n" <>
      "Call-ID: old-call-id\r\n" <>
      "CSeq: 77 MESSAGE\r\n" <>
      "Contact: <sip:alice@82.184.8.2:53936>\r\n" <>
      pai_line <>
      "Subject: jeudi\r\n" <>
      "Conversation-ID: conv-42\r\n" <>
      "X-Private: do-not-forward\r\n" <>
      "Content-Type: text/plain;charset=UTF-8\r\n" <>
      "Content-Length: #{byte_size(body)}\r\n\r\n" <> body
  end

  # Inject an out-of-dialog MESSAGE for `user`, on a mockup instance of its own.
  defp inject_message(user, pai \\ nil) do
    {:ok, req} = SIPMsg.parse(inbound_wire(user, pai), fn _, _, _, _ -> :ok end)
    callid = SIP.Msg.Ops.generate_from_or_to_tag()
    branch = "z9hG4bKinjected" <> SIP.Msg.Ops.generate_from_or_to_tag()

    {:ok, uri} = SIP.Uri.parse("sip:#{user}@unit.test")
    ruri = SIP.Uri.set_uri_param(uri, "unittest", "inj")
    routed = SIP.Transport.Selector.select_transport(ruri)
    :ok = Mockup.attach_probe(routed.tp_pid)

    req = %{
      req
      | ruri: ruri,
        callid: callid,
        via: ["SIP/2.0/UDP 82.184.8.2:53936;branch=#{branch}"]
    }

    Mockup.inject(routed.tp_pid, req)
    callid
  end

  defp await_response(callid) do
    receive do
      {:sip_mockup, {:response_sent, code, %{callid: ^callid} = rsp}} when code >= 200 -> rsp
      {:sip_mockup, {:response_sent, _code, %{callid: ^callid}}} -> await_response(callid)
    after
      3_000 -> flunk("no final response to the MESSAGE on call #{callid}")
    end
  end

  # File.write/2 creates the file before it fills it: existing is not written.
  defp read_journal(path) do
    assert eventually(fn -> match?({:ok, %{size: size}} when size > 0, File.stat(path)) end)
    File.read!(path)
  end

  defp eventually(fun, tries \\ 50) do
    cond do
      fun.() -> true
      tries == 0 -> false
      true -> Process.sleep(50) && eventually(fun, tries - 1)
    end
  end
end
