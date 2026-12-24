defmodule Elixip.Test.PKI do
  @moduledoc """
  Throw-away PKI for outbound TLS verification tests.

  One CA signs a server certificate with DNS/IPv4/IPv6 SANs and another with the
  wrong DNS name. A second CA signs a certificate with the right SANs: this
  isolates an unknown-CA failure from a hostname failure. Nothing is committed;
  keys and one-day certificates are generated under the system temporary dir.

  Tests that need real key material are tagged `:needs_pki`. Test helpers exclude
  that tag when `openssl` is unavailable, as the socket2 fork's own suite does.
  """

  @doc "Paths to the generated material, or `:unavailable`."
  @spec paths() :: map() | :unavailable
  def paths do
    case :persistent_term.get(__MODULE__, nil) do
      nil ->
        result = generate()
        :persistent_term.put(__MODULE__, result)
        result

      cached ->
        cached
    end
  end

  @spec available?() :: boolean()
  def available?, do: paths() != :unavailable

  defp generate do
    with {:ok, openssl} <- find_openssl(),
         dir =
           Path.join(System.tmp_dir!(), "elixip-high04-#{:erlang.unique_integer([:positive])}"),
         :ok <- File.mkdir_p(dir),
         :ok <- build(openssl, dir) do
      server_key = Path.join(dir, "server.key")

      %{
        dir: dir,
        ca: Path.join(dir, "ca.pem"),
        other_ca: Path.join(dir, "other-ca.pem"),
        server_cert: Path.join(dir, "server.pem"),
        server_key: server_key,
        wrong_name_cert: Path.join(dir, "wrong-name.pem"),
        wrong_name_key: server_key,
        other_cert: Path.join(dir, "other-ca-server.pem"),
        other_key: server_key
      }
    else
      _ -> :unavailable
    end
  end

  defp find_openssl do
    case System.find_executable("openssl") do
      nil -> :error
      path -> {:ok, path}
    end
  end

  @good_san "subjectAltName=DNS:proxy.example.com,DNS:localhost,IP:127.0.0.1,IP:0:0:0:0:0:0:0:1\n" <>
              "extendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n"
  @wrong_san "subjectAltName=DNS:other.example.com\n" <>
               "extendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n"

  defp build(openssl, dir) do
    steps = [
      ~w(req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 1 -subj /CN=ElixipHigh04CA),
      ~w(req -x509 -newkey rsa:2048 -nodes -keyout other-ca.key -out other-ca.pem -days 1 -subj /CN=ElixipHigh04OtherCA),
      ~w(req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj /CN=proxy.example.com)
    ]

    with :ok <- run_all(openssl, dir, steps),
         :ok <- File.write(Path.join(dir, "good.ext"), @good_san),
         :ok <- File.write(Path.join(dir, "wrong.ext"), @wrong_san),
         :ok <-
           run_all(openssl, dir, [
             ~w(x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 1 -extfile good.ext),
             ~w(x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAserial ca.srl -out wrong-name.pem -days 1 -extfile wrong.ext),
             ~w(x509 -req -in server.csr -CA other-ca.pem -CAkey other-ca.key -CAcreateserial -out other-ca-server.pem -days 1 -extfile good.ext)
           ]) do
      :ok
    end
  end

  defp run_all(openssl, dir, steps) do
    Enum.reduce_while(steps, :ok, fn args, :ok ->
      case System.cmd(openssl, args, cd: dir, stderr_to_stdout: true) do
        {_out, 0} -> {:cont, :ok}
        {out, code} -> {:halt, {:error, {code, out}}}
      end
    end)
  end
end
