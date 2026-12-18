defmodule Kelix.Mod.Queue.AnnounceTest do
  @moduledoc """
  Lot A10 of `docs/design/acd-plan.md`: the announcements of a waiting call.

  Framework half (§2 item 5) is `apps/elixip2/test/reply_182_body_test.exs`:
  `reply_invite_with_body/3` sends a `182` with a reason phrase and a non-SDP
  body, and adds no SDP to it.

  Here, end to end on a kelixip node under test (on the model of
  `queue_acd_media_script_test.exs`): with `announce` set on the queue, a
  caller parked in the queue gets a `182 Queued` at entry and one every
  `announce` seconds, the XML document of `docs/kelixip/modules/queue.md`'s
  annex as body (position, waiting, wait, estimate) and the same figures in the
  reason phrase — and the SDP of the earlier `183` is not repeated. When an
  agent logs in and takes the call, the announcements stop and the 200 goes.
  """
  use ExUnit.Case, async: false
  import SIP.Test.Wait

  alias Kelix.Mod.{DialogState, Presence, Queue, Registrar}
  alias Kelix.Mod.Queue.Agents
  alias Kelix.Mod.Queue.Server
  alias SIP.Test.Peers.Manual
  alias SIP.Test.Transport.Mockup

  @domain "ann.example"
  @acd_domain "acd.ann.example"
  @slug "support"

  @acd_script Path.expand("../../kelixip/scripts/acd-media.exs", __DIR__)

  @offer """
  v=0\r
  o=- 1 1 IN IP4 192.168.1.50\r
  s=-\r
  c=IN IP4 192.168.1.50\r
  t=0 0\r
  m=audio 40000 RTP/AVP 8 0 101\r
  a=rtpmap:8 PCMA/8000\r
  a=rtpmap:0 PCMU/8000\r
  a=rtpmap:101 telephone-event/8000\r
  a=sendrecv\r
  """

  setup do
    prev_ms = Application.get_env(:elixip2, :mediaserver)
    prev_sel = Application.get_env(:elixip2, :mediaserver_selector)

    Application.put_env(:elixip2, :mediaserver, %{module: :mockup, url: "http://127.0.0.1:8080"})
    Application.delete_env(:elixip2, :mediaserver_selector)

    on_exit(fn ->
      if prev_ms,
        do: Application.put_env(:elixip2, :mediaserver, prev_ms),
        else: Application.delete_env(:elixip2, :mediaserver)

      if prev_sel, do: Application.put_env(:elixip2, :mediaserver_selector, prev_sel)
    end)

    # the node's (empty) media pool would inject module: :unavailable per
    # instance; stop it for the suite, as queue_acd_media_script_test.exs does
    :ok = Supervisor.terminate_child(Kelix.Supervisor, Kelix.MediaPool)
    on_exit(fn -> Supervisor.restart_child(Kelix.Supervisor, Kelix.MediaPool) end)

    Kelix.Test.Fixtures.serve_domains("""
    [[domain]]
    name = "#{@domain}"

    [[domain]]
    name = "#{@acd_domain}"

      [[domain.call]]
      default = true
      script = "#{@acd_script}"
    """)

    start_supervised!(Registrar)
    start_supervised!(Presence)
    start_supervised!({DialogState, retry_ms: 20})

    path = Path.join(System.tmp_dir!(), "kelix-ann-#{System.unique_integer([:positive])}.json")
    on_exit(fn -> File.rm_rf!(path) end)
    start_supervised!(Queue.child_spec(:queue, %{"queue_file" => path, "poll_ms" => 50}))

    Kelix.Test.Fixtures.with_module("queue", Queue)

    {:ok, _} =
      Queue.handle_control("create", %{
        "domain" => @acd_domain,
        "slug" => @slug,
        "join_empty" => "true",
        "announce" => "1"
      })

    :ok
  end

  defp handset(user, instance) do
    %SIP.Uri{userpart: user, domain: "10.0.0.#{byte_size(instance)}", port: 5060}
    |> SIP.Uri.set_uri_param("unittest", instance)
  end

  defp peer!(uri) do
    tp = SIP.Transport.Selector.select_transport(uri).tp_pid
    :ok = Mockup.set_peer(tp, Manual)
    :ok = Mockup.attach_probe(tp)
    tp
  end

  defp register(user, instance) do
    req = %{
      method: :REGISTER,
      to: %SIP.Uri{userpart: user, domain: @domain},
      ruri: %SIP.Uri{userpart: user, domain: @domain},
      contact: handset(user, instance),
      expires: 3600,
      callid: "reg-#{user}-#{System.unique_integer([:positive])}"
    }

    {:registered, _} = Registrar.save(req, @domain)
    :ok = Presence.registration_changed(@domain, user)
  end

  @flow %{received: {:udp, {10, 0, 0, 9}, 5060}, tp_pid: self(), tp_module: SIP.Transport.Mockup}

  defp publish(user) do
    doc = SIP.Presence.Doc.new("sip:#{user}@#{@domain}", :open)

    pub =
      %SIP.Publication{
        username: user,
        domain: @domain,
        event: "presence",
        operation: :initial,
        content_type: "application/pidf+xml",
        body: "<presence/>",
        doc: doc,
        sender: "sip:#{user}@#{@domain}",
        flow: @flow
      }
      |> SIP.Publication.grant(3600)

    {:ok, _, _} = Presence.publish(@domain, pub)
  end

  defp member(user) do
    aor = "#{user}@#{@domain}"

    {:ok, _} =
      Queue.handle_control("member add", %{
        "domain" => @acd_domain,
        "slug" => @slug,
        "aor" => aor
      })

    assert until!(fn -> Agents.member(aor) != nil end)
    aor
  end

  defp invite(instance, callid) do
    branch = SIP.Msg.Ops.generate_branch_value()

    ruri =
      %SIP.Uri{scheme: "sip:", userpart: @slug, domain: @acd_domain}
      |> SIP.Uri.set_uri_param("unittest", instance)
      |> SIP.Transport.Selector.select_transport()

    %{
      "Max-Forwards" => "70",
      method: :INVITE,
      ruri: ruri,
      from: %SIP.Uri{
        scheme: "sip:",
        userpart: "alice",
        domain: @domain,
        hparams: %{"tag" => "alice-" <> callid}
      },
      to: %SIP.Uri{scheme: "sip:", userpart: @slug, domain: @acd_domain},
      contact: handset("alice", instance),
      callid: callid,
      cseq: [1, :INVITE],
      transid: branch,
      via: ["SIP/2.0/UDP 10.0.0.1:5060;branch=#{branch}"],
      useragent: "alice-test",
      contenttype: "application/sdp",
      body: [%{contenttype: "application/sdp", data: @offer}],
      contentlength: byte_size(@offer)
    }
  end

  defp xml_body(resp) do
    case Map.get(resp, :body) do
      [%{contenttype: "application/queue+xml", data: data} | _] -> data
      _ -> nil
    end
  end

  # A CANCEL matches the INVITE's transaction: same branch, same CSeq number
  # (RFC 3261 §9.1) — the pattern of `queue_acd_media_script_test.exs`.
  defp cancel(invite) do
    [cseq, _] = invite.cseq
    %{invite | method: :CANCEL, cseq: [cseq, :CANCEL], body: [], contentlength: 0}
  end

  # ── the proves of the lot ────────────────────────────────────────────────────

  test "a parked caller gets a 182 Queued at entry, then every announce second, with the XML body" do
    # registered and present, but never logged in: nobody to ring
    aor = member("bob-ann")
    register("bob-ann", "ann-bob")
    publish("bob-ann")
    assert until!(fn -> Agents.state(aor) == :logged_out end)

    alice_tp = peer!(handset("alice", "ann-a"))
    Mockup.inject(alice_tp, invite("ann-a", "ann-call-1"))

    assert_receive {:sip_mockup, {:response_sent, 100, _}}, 5_000
    assert_receive {:sip_mockup, {:response_sent, 183, _}}, 5_000

    # the 182 at entry: reason phrase carries the figures, body is the annex's
    # XML — not SDP
    assert_receive {:sip_mockup, {:response_sent, 182, resp182}}, 5_000
    assert resp182.reason =~ "position 1"
    xml = xml_body(resp182)
    assert is_binary(xml)
    assert xml =~ ~s(<queue xmlns="urn:ives:kelixip:queue:announcement")
    assert xml =~ "<position>1</position>"
    assert xml =~ "<waiting>1</waiting>"
    assert xml =~ "<estimate>0</estimate>"
    refute xml =~ "v=0"

    # and again one announce period (1 s) later
    assert_receive {:sip_mockup, {:response_sent, 182, resp182b}}, 4_000
    assert xml_body(resp182b) =~ "<position>1</position>"

    # nobody rings while parked
    refute_receive {:sip_mockup, {:request_sent, :INVITE, _}}, 300

    # the agent logs in: the hunt offers him the call, the announcements stop
    assert :ok = Agents.login(aor)
    assert until!(fn -> Agents.state(aor) == :available end)

    bob_tp = peer!(handset("bob-ann", "ann-bob"))
    assert_receive {:sip_mockup, {:request_sent, :INVITE, fwd}}, 5_000
    assert fwd.ruri.userpart == "bob-ann"

    Manual.simulate(bob_tp, 200, 0)
    assert_receive {:sip_mockup, {:response_sent, 200, _}}, 5_000
  end

  test "the estimate is the average length of the last served calls, in seconds" do
    assert Server.estimate_seconds([]) == 0
    assert Server.estimate_seconds([5_000]) == 5
    assert Server.estimate_seconds([5_000, 7_000]) == 6
    assert Server.estimate_seconds([1_500]) == 1
  end

  test "announcement/3 answers the figures of a waiting call, by Call-ID" do
    _aor = member("bob-ann2")
    register("bob-ann2", "ann-bob2")
    publish("bob-ann2")

    alice_tp = peer!(handset("alice", "ann-b"))
    inv = invite("ann-b", "ann-call-2")
    Mockup.inject(alice_tp, inv)
    assert_receive {:sip_mockup, {:response_sent, 183, _}}, 5_000
    Process.sleep(300)

    assert {:ok, ann} = Queue.announcement(%{domain: @acd_domain}, @slug, "ann-call-2")
    assert ann.announce == 1
    assert ann.position == 1
    assert ann.waiting == 1
    assert is_integer(ann.wait) and ann.wait >= 0
    assert ann.estimate == 0

    # an unknown Call-ID is not waiting
    assert {:error, :not_found} = Queue.announcement(%{domain: @acd_domain}, @slug, "nope")
    assert {:error, :unknown_queue} = Queue.announcement(%{domain: @acd_domain}, "nope", "x")

    # the caller gives up: the call leaves the queue and the scenario stops
    # polling it. A parked scenario that outlived its test would re-poll into
    # the next test's server (the same queue, the same registry name) and take
    # a place in its waiting list.
    Mockup.inject(alice_tp, cancel(inv))
    assert_receive {:sip_mockup, {:response_sent, 487, _}}, 5_000

    assert until!(fn ->
             match?({:error, :not_found}, Queue.announcement(%{domain: @acd_domain}, @slug, "ann-call-2"))
           end)
  end
end
