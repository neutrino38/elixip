defmodule SIP.B2bua.Profile do
  @moduledoc """
  Offer profiles and the fallback ladder (design §7.5, P5).

  A profile says how the media we offer the callee is *carried* — WebRTC's
  DTLS-SRTP/SAVPF over ICE, the plain-RTP feedback profile, or plain RTP. It is
  only meaningful with `{:mediaserver, …}`: choosing a profile means generating
  an offer, and a signalling relay forwards the caller's.

      %SIP.B2bua.Peer{profile: :webrtc_if_supported}

  The ladder is `webrtc → avpf → avp`, and an `_if_supported` profile walks down
  it when the callee refuses (`%Peer{fallback_on:}`, 488 by default). A
  `_required` one has a single rung: its refusal is the attempt's answer.

  `nil` — the default — is **not** a rung. It means the ladder is not in play at
  all: the offer is built from the peer's `outbound:` media options exactly as it
  was before P5, which is what keeps every scenario written before it unchanged.

  A provider target may clamp the ladder for its own attempt only, with the
  `webrtc:` attempt option of `SIP.B2bua.TargetProvider.next_target/3` — see
  `attempt_ladder/2`. The base profile stays on the peer; the clamp never
  rewrites it.
  """

  @type rung :: :webrtc | :avpf | :avp
  @type t ::
          nil
          | :webrtc_required
          | :webrtc_if_supported
          | :avpf_required
          | :avpf_if_supported
          | :avp

  @ladder [:webrtc, :avpf, :avp]

  @doc """
  The rungs a profile will try, in order. `[]` for `nil` (P5 not in play).

  A `_required` profile stops at its own rung; an `_if_supported` one continues
  down the ladder. `:avp` is the bottom, so it has nothing below it either way.
  """
  @spec ladder(t()) :: [rung()]
  def ladder(nil), do: []
  def ladder(:webrtc_required), do: [:webrtc]
  def ladder(:avpf_required), do: [:avpf]
  def ladder(:avp), do: [:avp]
  def ladder(:webrtc_if_supported), do: @ladder
  def ladder(:avpf_if_supported), do: [:avpf, :avp]
  def ladder(_other), do: []

  @doc """
  The ladder ONE ATTEMPT walks: the peer's base ladder, clamped by the
  attempt's `webrtc:` flag — the option a `SIP.B2bua.TargetProvider` may carry
  in the `opts` of `next_target/3`.

  A target known never to do WebRTC (`webrtc: false`) is offered the bottom
  rung straight away, without spending a refused offer to discover it: an
  `_if_supported` ladder collapses to its last rung (`:avp` for every ladder
  today). A `_required` profile is one rung and stays one rung — an explicit
  scenario choice outranks the target's flag — and so does `nil`, where no
  offer is generated at all and the flag has nothing to act on. Any value but
  `false` (absent, `true`) leaves the base ladder untouched.

  The clamp is per attempt: the next target the provider hands out is clamped
  by ITS OWN flag, against the peer's base profile — which is why the base
  profile stays on the peer and this function exists rather than a rewritten
  peer.
  """
  @spec attempt_ladder(t(), boolean() | nil) :: [rung()]
  def attempt_ladder(profile, webrtc \\ nil)

  def attempt_ladder(profile, false) do
    case ladder(profile) do
      [] -> []
      [rung] -> [rung]
      rungs -> [List.last(rungs)]
    end
  end

  def attempt_ladder(profile, _webrtc), do: ladder(profile)

  @doc """
  Is this a profile we know? Used at leg creation, so an unknown one is refused
  where it was written rather than silently offering something else.
  """
  @spec valid?(term()) :: boolean()
  def valid?(nil), do: true

  def valid?(profile) when is_atom(profile) do
    profile in [:webrtc_required, :webrtc_if_supported, :avpf_required, :avpf_if_supported, :avp]
  end

  def valid?(_other), do: false

  @doc """
  The media-connection options that produce this rung's offer.

  Merged **over** the peer's own `outbound:` options: the scenario says which
  medias and codecs it wants, the profile says how they are carried.
  """
  @spec conn_opts(rung()) :: keyword()
  def conn_opts(:webrtc), do: [webrtc: :yes]
  def conn_opts(:avpf), do: [webrtc: :no, rtp_profile: :avpf]
  def conn_opts(:avp), do: [webrtc: :no, rtp_profile: :avp]
end
