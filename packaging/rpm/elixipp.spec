# elixipp.spec — the SIP test-tool escript (BUILD.md § elixipp, ELIXIPP.md).
#
# The payload is PRE-BUILT: Source0 is the staged tarball produced by
# packaging/stage-elixipp.sh (a `mix escript.build` output). Unlike kelixip's
# release, the escript is pure BEAM bytecode — no embedded ERTS, no native code —
# so it does not need to be assembled on the target OS; it only needs a matching
# Erlang/OTP runtime to run. See packaging/README.md.
#
#   rpmbuild -bb --define "_topdir <dir>" packaging/rpm/elixipp.spec

Name:           elixipp
Version:        1.10.3
Release:        1%{?dist}
Summary:        SIP scenario test tool driven by the Finite State Language
License:        BUSL-1.1
URL:            https://github.com/neutrino38/elixip
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

# escript needs an Erlang runtime; :logger/:inets/:crypto are elixip2's declared
# extra_applications (apps/elixip2/mix.exs). Elixir's own stdlib travels inside the
# escript (mix escript.build embeds it) — only the OTP applications it calls into
# still have to come from the host.
Requires:       erlang-erts, erlang-kernel, erlang-stdlib, erlang-crypto, erlang-inets

%description
elixipp is a SIP scenario test tool — a sipp-like replacement driven by the Finite
State Language (FSL): signaling over SIP/UDP/TCP/TLS/WSS, and able to drive a media
server to fully simulate SIP calls (registration, calls, WebRTC).

This package ships the escript alone: a self-contained BEAM bytecode archive that
needs only an Erlang/OTP runtime, no Elixir installation.

%prep
%setup -q

%build
# Nothing to build: Source0 carries the pre-built escript (see packaging/README.md).

%install
rm -rf %{buildroot}
install -D -m 0755 bin/elixipp %{buildroot}%{_bindir}/elixipp

%files
%doc doc/ELIXIPP.md doc/FSL.md
%{_bindir}/elixipp

%changelog
* Thu Dec 24 2026 Emmanuel BUU <emmanuel.buu@ives.fr> - 1.10.3-1
- Released together with kelixip 1.10.3-1. The shared elixip2 stack clamps
  a provider target's offer ladder from its own webrtc: attempt option,
  including the first target. Scenario-code change: none.
- User-Agent is now Elixipp-1.10.3.

* Sat Dec 19 2026 Emmanuel BUU <emmanuel.buu@ives.fr> - 1.10.2-2
- Rebuilt with kelixip 1.10.2-2: the shared elixip2 stack reports
  {:answered, uri} to a TargetProvider when a target takes the call (the
  hunt closes on the answer). Scenario-code change: none.
* Sat Dec 19 2026 Emmanuel BUU <emmanuel.buu@ives.fr> - 1.10.2-1
- Released together with kelixip 1.10.2-1. No scenario-code change.
- User-Agent is now Elixipp-1.10.2.

* Fri Dec 18 2026 Emmanuel BUU <emmanuel.buu@ives.fr> - 1.10.1-1
- Released together with kelixip 1.10.1-1. No scenario-code change.
- User-Agent is now Elixipp-1.10.1.

* Sat Dec 12 2026 Emmanuel BUU <emmanuel.buu@ives.fr> - 1.10.0-2
- Security: the escript embeds mint 1.12.0 (was 1.11.0), clearing the same six
  advisories as kelixip 1.10.0-4. No scenario-code change.

* Fri Dec 11 2026 Emmanuel BUU <emmanuel.buu@ives.fr> - 1.10.0-1
- Released together with kelixip 1.10.0-1.

* Wed Nov 04 2026 Emmanuel BUU <latribuu@proton.me> - 1.9.1-1
- Released together with kelixip 1.9.1-1.
- Digest: the RFC 8760 spelling SHA-256 is accepted, and challenges advertise it.
- User-Agent is now Elixipp-1.9.1.

* Mon Oct 26 2026 Emmanuel BUU <latribuu@proton.me> - 1.9.0-1
- Released together with kelixip 1.9.0-1.
- bridge/1 intercept: and b2bua_reply_on/5; SIPMsg.register_redactor/2.
- User-Agent is now Elixipp-1.9.0.

* Sat Oct 24 2026 Emmanuel BUU <latribuu@proton.me> - 1.8.2-1
- Released together with kelixip 1.8.2-1.
- SIP.Msg.Ops.header_uri/2: the From or the To of a message as a URI,
  whether the parser left it as a string or not.
- User-Agent is now Elixipp-1.8.2.

* Sat Oct 24 2026 Emmanuel BUU <latribuu@proton.me> - 1.8.1-1
- Released together with kelixip 1.8.1-1.
- certifi 2.18.0 (root CA bundle) and req 0.7.5.
- The package's changelog is whole again: rpm stopped reading it at an entry
  out of date order, so the 1.8.0 packages carried it down to 1.7.0 only.
- User-Agent is now Elixipp-1.8.1.

* Wed Oct 21 2026 Emmanuel BUU <latribuu@proton.me> - 1.8.0-2
- media_speech_available(): whether the media server can serve speech now.
  A B2BUA call that asks for speech is refused with 503 Speech Processing
  Unavailable without it, and the speech_bot scenario answers the same.
- Needs mediaserver 1.19.0 for the availability; an older one is only
  asked whether it is configured.

* Wed Oct 21 2026 Emmanuel BUU <latribuu@proton.me> - 1.8.0-1
- Released together with kelixip 1.8.0-1: a SpeechProcessor between the legs
  of a B2BUA (`speech:` in the media tuple), the speech verbs of a scenario
  (media_start_speech, media_say, media_stop_speaking, media_stop_speech,
  media_voices), the speech_bot scenario, and AMR-WB in the codec
  vocabulary. Needs mediaserver 1.19.0.
- User-Agent is now Elixipp-1.8.0.

* Mon Oct 19 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.5-1
- Released together with kelixip 1.6.5-1; the SIP stack it shares no longer
  raises on a P-Asserted-Identity holding two bracketed values on one line.

* Sun Oct 18 2026 Emmanuel BUU <latribuu@proton.me> - 1.7.1-1
- Released together with kelixip 1.7.1-1: 1.7.0 with the SIP stack changes of
  1.6.4-2 to 1.6.4-8 (B2BUA trunk reachability and outbound digest, a host
  name in the Contact, TLS/TCP socket errors no longer crash the transport),
  and those of 1.6.5-1 to 1.6.5-5 (a P-Asserted-Identity holding two
  bracketed values on one line no longer raises, the 2xx names the remote tag
  of an outbound dialog).
- User-Agent is now Elixipp-1.7.1.

* Sun Oct 18 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.4-8
- Released together with kelixip 1.6.4-8; nothing changes in the tool.

* Sat Oct 17 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.4-7
- Released together with kelixip 1.6.4-7; the SIP stack it shares can name a
  host in the Contact of a dialog the far end opened.

* Sat Oct 17 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.4-6
- Released together with kelixip 1.6.4-6; nothing changes in the tool.

* Fri Oct 16 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.4-5
- Released together with kelixip 1.6.4-5; a TLS or TCP socket error no longer
  crashes the transport process.

* Mon Oct 12 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.4-4
- Released together with kelixip 1.6.4-4; nothing changes in the tool.

* Mon Oct 12 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.4-3
- Released together with kelixip 1.6.4-3; nothing changes in the tool.

* Mon Oct 12 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.4-2
- Released together with kelixip 1.6.4-2.
- B2BUA: a peer's trunk_pid is asked {:reachable?, uri} before each target,
  and a target reported down is skipped unsent; it is told each attempt's
  outcome ({:call_result, target, code}).
- B2BUA: a peer's credentials answer a 401/407 on the outbound leg; the
  request is sent again once with the digest.
- trust_asserted_identity/1 records an inbound P-Asserted-Identity as the
  identity a forward asserts.
- Digest: a challenge naming SHA-256, the RFC 8760 spelling, is answered.

* Thu Oct 08 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.4-1
- Released together with kelixip 1.6.4-1.
- Several video streams and BUNDLE on a WebRTC leg; a stream the peer stops
  sending on is paused, not withdrawn.
- The SIP parser accepts header names in any case, the compact forms and a
  colon without a space after it.
- Elixip.Security.report/1: a no-op without a sink, so the tool reports
  nothing and needs nothing.
- User-Agent is now Elixipp-1.6.4.

* Wed Oct 07 2026 Emmanuel BUU <latribuu@proton.me> - 1.7.0-1
- Released together with kelixip 1.7.0-1.
- File transfer verbs for scenarios (upload_file, download_file,
  send_file_page, file_info) and the example pair uac_file_message.exs /
  uas_file_message.exs.
- User-Agent is now Elixipp-1.7.0.

* Tue Oct 06 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.3-2
- Released together with kelixip 1.6.3-2.
- RFC 4028 session timers in the dialog layer, off by default
  (config :elixip2, :session_timer): scenarios send and answer what they did
  before unless they enable them.

* Sat Oct 03 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.3-1
- Released together with kelixip 1.6.3-1.
- PIDF: extension elements of <rpid:activities> are read and written as marks.
- User-Agent is now Elixipp-1.6.3.

* Wed Sep 30 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.2-1
- Released together with kelixip 1.6.2-1.
- UAC.Page and UAS.Page: built-in page-mode MESSAGE scenarios, driven by
  --to, --body, --content-type, --expires, --count, --interval, --expect and
  --code.
- User-Agent is now Elixipp-1.6.2.

* Sun Sep 27 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.1-1
- Released together with kelixip 1.6.1-1.
- User-Agent is now Elixipp-1.6.1.

* Sun Sep 27 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.0-9
- A scenario state that raises tears down what it had set up: teardown now runs
  on the context the failing state had built, so both legs and the media session
  are released and the caller can hang up.
- A dialog monitors its application and ends with it, hung up first when there is
  a session to end, instead of answering 503 to every later in-dialog request.
- elixipp: the live monitor display is corrected, and a scenario may play and
  record on the same leg at once.
- elixipp: WebSocket text client leg (text_transport: :ws).

* Sat Sep 26 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.0-8
- Rebuild, released together with kelixip 1.6.0-8 (a REGISTER dialog ends
  with its registrar session).

* Sat Sep 26 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.0-7
- List NOTIFYs are deflated as soon as the body passes 500 octets, when the
  watcher accepts it. The bound was 1200 for the body alone, which ignored the ~700
  octets of headers a list NOTIFY carries over IPv6: a three-entry list went out
  clear in a 1806-octet datagram, which the path fragmented and the watcher never
  received.

* Sat Sep 26 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.0-6
- Rebuild, released together with kelixip 1.6.0-6.

* Sat Sep 19 2026 Emmanuel BUU <latribuu@proton.me> - 1.5.5-2
- Rebuild only: the 1.5.5-1 changelog listed the WSS hardening alone, written
  before the rest of the release landed. No code change.

* Fri Sep 18 2026 Emmanuel BUU <latribuu@proton.me> - 1.6.0-1
- The Finite State Language leaves the tree: it is now the separate package
  finite_state_language (OTP app :fsl, Apache-2.0). Scenarios keep the names they
  use: SIP.Scenario stays the facade a scenario uses.
- User-Agent is now Elixipp-1.6.0.

* Tue Sep 15 2026 Emmanuel BUU <latribuu@proton.me> - 1.5.5-1
- sip: an INVITE server transaction no longer carries timer F, which ended every
  call ringing longer than 32 s with a 408 to the caller. The remaining bound is
  :sip_timer_ist_ringing, 600 000 ms.
- sip: when the stack answers 408 for a scenario that did not reply, the scenario
  is told, so it can end the leg it opened.
- sip: a 183 with no body no longer raises inside the server transaction.
- sip: P-Asserted-Identity is read as a whole URI, display name kept, and the two
  comma-separated values of RFC 3325 §9.1 are read apart.
- sip: a URI built field by field gets its scheme's default port; it used to
  travel portless and the request never went out.
- sip: a received request is marked with the transport it came in over.
- b2bua: early media, as the `early_media:` option of the media mode, off by
  default.
- WSS: the WebSocket layer is hardened — the shared stack, so the tool gets it too.
  What a fragmented message accumulates is bounded.
- The unused dependency on socket is dropped.
- User-Agent is now Elixipp-1.5.5.

* Thu Sep 10 2026 Emmanuel BUU <latribuu@proton.me> - 1.5.4-1
- sip: what the depacketizer accumulates is bounded, and a malformed header value
  no longer raises — the shared stack, so the tool gets it too.
- sip: an oversized message is answered 513 rather than silently dropped.
- User-Agent is now Elixipp-1.5.4.

* Tue Sep 08 2026 Emmanuel BUU <latribuu@proton.me> - 1.5.3-1
- The escript follows the umbrella version; nothing changed in the tool itself.
- User-Agent is now Elixipp-1.5.3.
* Sun Sep 06 2026 Emmanuel BUU <latribuu@proton.me> - 1.5.2-1
- Multi-interface: a scenario reads and writes IPv6 addresses in SIP messages, and
  a UAC leg binds the family of the address it dials.
- The outbound TLS and WSS legs verify the certificate they are offered when
  :tls_verify is on; the name checked is the SIP domain of the URI (RFC 5922).
- Real-time text on a WebRTC data channel (RFC 8865), offered by default on a
  WebRTC leg; text_transport: :rtp asks for m=text instead.
- A B2BUA call can be recorded on both legs at once (media_record(leg: :outbound)),
  one file per leg; media_leg_of/1 says which leg an :ms_event belongs to.
- User-Agent is now Elixipp-1.5.2.
* Sat Aug 22 2026 Emmanuel BUU <latribuu@proton.me> - 1.5.1-1
- First packaged release of the elixipp escript.
