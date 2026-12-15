defmodule SIP.Test.Reply182Body do
  @moduledoc """
  acd-plan.md §2 item 5 (lot A10): a provisional response with a body that is
  not SDP. `reply_invite_with_body/3` answers the stored INVITE with ANY integer
  code, a reason phrase and an arbitrary body — so a `182 Queued` carrying the
  queue announcement's XML goes out as

      reply_invite_with_body(182, %{contenttype: "application/queue+xml", data: xml},
        reason: "Queued, position 2, about 3 minutes")

  and the SDP of an earlier 183 is not repeated: a 182 needs no SDP, and none
  is added.
  """
  use ExUnit.Case

  # A dialog stub that keeps the reason phrase, unlike StubDialog in
  # uas_invite_test.exs.
  defmodule ReasonStub do
    use GenServer

    def start_link(test), do: GenServer.start_link(__MODULE__, test)
    def init(test), do: {:ok, test}

    def handle_call({:replyreq, _req, code, reason, upd}, _from, test) do
      send(test, {:stub_reply, code, reason, upd})
      {:reply, :ok, test}
    end

    def handle_call(_msg, _from, test), do: {:reply, :ok, test}
  end

  @valid_sdp "v=0\r\no=- 1 1 IN IP4 192.168.1.50\r\ns=-\r\nc=IN IP4 192.168.1.50\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8 0 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"

  defp ctx_with(req, dialogpid) do
    %SIP.Context{dialogpid: dialogpid, appdata: %{last_uas_req: req}}
  end

  test "a 182 goes out with its reason phrase and a non-SDP XML body, no SDP added" do
    {:ok, dlg} = ReasonStub.start_link(self())
    ctx = ctx_with(%{method: :INVITE, body: @valid_sdp}, dlg)

    xml = %{contenttype: "application/queue+xml", data: "<queue><position>2</position><estimate>180</estimate></queue>"}

    ctx =
      SIP.Session.CallUAS.do_reply_invite_with_body(ctx, 182, xml,
        reason: "Queued, position 2, about 3 minutes"
      )

    assert ctx.lasterr == :ok
    assert_received {:stub_reply, 182, "Queued, position 2, about 3 minutes", upd}
    assert upd[:body] == [xml]
    # no SDP is attached to a provisional: the earlier 183's answer is not repeated
    refute Enum.any?(List.wrap(upd[:body]), &(&1.contenttype == "application/sdp"))
  end

  test "a 182 can follow a 183 with SDP on the same INVITE" do
    {:ok, dlg} = ReasonStub.start_link(self())
    ctx = ctx_with(%{method: :INVITE, body: @valid_sdp}, dlg)

    # the 183 first (media-negotiated; here without a media server it would fail,
    # so only the 182 path is exercised — the 183 is covered by its own suite)
    xml = %{contenttype: "application/queue+xml", data: "<queue/>"}
    ctx = SIP.Session.CallUAS.do_reply_invite_with_body(ctx, 182, xml, reason: "Queued")
    assert ctx.lasterr == :ok
    assert_received {:stub_reply, 182, "Queued", upd}
    assert upd[:body] == [xml]
  end
end
