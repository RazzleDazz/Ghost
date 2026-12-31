# Cloudflare Tunnel + Zero Trust Access Runbook

This runbook locks your local Ghost receiver (`mock_server.py`) strictly to loopback (`127.0.0.1:8787`) behind Cloudflare Zero Trust Access so no unauthenticated traffic ever reaches your device.

## 1. Bind the Origin Strictly to Loopback
Never bind `mock_server.py` to `0.0.0.0`.
```bash
python3 mock_server.py --host 127.0.0.1 --port 8787
```

## 2. Configure Cloudflare Access at the Edge (Before Starting `cloudflared`)
In the **Cloudflare Zero Trust Dashboard**:
1. Navigate to **Access -> Applications -> Add an application -> Self-hosted**.
2. Set **Application domain** to your exact admin hostname (e.g., `admin.zerodayfixes.com`) and leave **Path** blank so `/`, `/health`, and `/v1/bridge` are all covered.
3. Add a single **Allow** policy matching only your verified email address / identity provider. Do **not** add `Bypass` or `Everyone` rules.
4. Set a short session duration (e.g., 1–6 hours).

## 3. Verify Edge Protection Automatically
Run Ghost's built-in Zero Trust verifier **before** bringing up `cloudflared`:
```bash
python3 zero_trust_check.py --url https://admin.zerodayfixes.com/health
```
Expected result:
- `"ok": true`
- `"status": 302`
- `"verdict": "protected_by_cloudflare_access"`

If you see `"status": 530` (`tunnel_offline_no_access_edge_gate`) or `"status": 200` (`exposed_without_access_gate`), fix the Cloudflare Access Application hostname/policy before proceeding.

## 4. Point `cloudflared` Only to Loopback
Ensure your tunnel ingress routes solely to `http://127.0.0.1:8787`:
```yaml
ingress:
  - hostname: admin.zerodayfixes.com
    service: http://127.0.0.1:8787
  - service: http_status:404
```
Then start the tunnel:
```bash
cloudflared tunnel run pixel-ghost-admin
```
