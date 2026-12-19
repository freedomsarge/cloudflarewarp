# Real IP from Cloudflare Proxy/Tunnel with LAN Whitelist

This is a fork of `github.com/fma965/cloudflarewarp`, which was originally based on `github.com/BetterCorp/cloudflarewarp`. This version has been significantly enhanced to dynamically fetch and update Cloudflare's IP ranges from the official Cloudflare API. This ensures the plugin always uses the most current IP list, improving reliability and security.

If Traefik is behind a Cloudflare Proxy/Tunnel, it won't be able to get the real IP from the external client as well as other information.

This plugin solves this issue by overwriting the `X-Real-IP` and `X-Forwarded-For` headers with an IP from the `Cf-Connecting-Ip` header for requests coming from Cloudflare. The plugin also writes the `Cf-Visitor` scheme to the `X-Forwarded-Proto` header, which can fix infinite redirect issues with applications like WordPress.

## Key Improvements in this Fork

- **Dynamic Cloudflare IP Ranges:** Instead of relying on a static, hardcoded list of Cloudflare IPs, this version fetches the latest IP ranges directly from the Cloudflare API.
- **Automatic Updates:** The IP list is automatically refreshed at a configurable interval, ensuring that changes to Cloudflare's infrastructure are picked up without manual intervention.
- **Resilient Startup:** If the Cloudflare API can't be reached, the plugin starts with a built-in copy of Cloudflare's ranges and retries with backoff, so a brief outage doesn't break your routers. One fetch and one refresh loop are shared across configuration reloads.

## Configuration

### Configuration Options

| Setting           | Allowed values | Default | Description                                                                   |
| :---------------- | :------------- | :------ | :---------------------------------------------------------------------------- |
| `trustip`         | `[]string`     | `[]`    | IP addresses or CIDR ranges treated like Cloudflare: their `Cf-Connecting-Ip` and `Cf-Visitor` headers are honored. Use this for the host running `cloudflared`. |
| `allowip`         | `[]string`     | `[]`    | IP addresses or CIDR ranges allowed to reach the service directly. Their Cloudflare headers are removed, so they can't spoof a client IP. Use this for LAN clients. |
| `refreshInterval` | `string`       | `24h`   | The interval at which to refresh the Cloudflare IP list (e.g., `12h`, `30m`). Minimum `1m`. |

Requests from any other source get `403 Forbidden`.

### Headers

For a request from Cloudflare (or a `trustip` source) carrying a valid `Cf-Connecting-Ip`, the plugin sets `X-Real-Ip` and `X-Forwarded-For` to that IP, `X-Forwarded-Proto` to the `Cf-Visitor` scheme (`http` or `https` only), and `X-Is-Trusted: yes`.

If `Cf-Connecting-Ip` isn't a valid IP, or `Cf-Visitor` is malformed, the request is still passed on but with `X-Is-Trusted: danger`, the Cloudflare headers and `X-Forwarded-For` removed, and `X-Real-Ip` set to the connecting address.

`X-Is-Trusted` sent by the client is always discarded.

> **Note:** the plugin changes headers, not the request's remote address. Traefik's access log and middlewares such as `ipAllowList` still see the Cloudflare edge IP unless configured to read `X-Forwarded-For`.

### Enable the Plugin

```yaml
experimental:
  plugins:
    cloudflarewarp:
      moduleName: github.com/freedomsarge/cloudflarewarp
      version: vX.Y.Z # the latest release tag
```

### Plugin Configuration Example

Here is an example of how to configure the plugin to trust a local `cloudflared` host, let the rest of the LAN in directly, and automatically use the latest Cloudflare IPs.

```yaml
http:
  middlewares:
    cloudflarewarp:
      plugin:
        cloudflarewarp:
          refreshInterval: 12h
          trustip:
            - 172.18.0.5 # cloudflared
          allowip:
            - 10.0.0.0/8
            - 192.168.0.0/16
  routers:
    my-router:
      rule: Path(`/whoami`)
      service: service-whoami
      entryPoints:
        - http
      middlewares:
        - cloudflarewarp

  services:
    service-whoami:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:5000
```

# Testing

```sh
go test -race ./...
```

CI also runs `golangci-lint` and the tests under [yaegi](https://github.com/traefik/yaegi), the interpreter Traefik uses to run plugins.
