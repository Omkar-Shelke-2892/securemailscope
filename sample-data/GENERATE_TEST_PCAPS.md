# Generating synthetic test PCAPs

Goal: produce 4-5 small pcaps where YOU know exactly what the correct
analysis output should be. Run this on your own machine (needs internet
for the docker pull, but nothing else external).

## Setup: a disposable local mail server + capture point

```bash
# 1. Run a throwaway Postfix+Dovecot mail server with STARTTLS enabled
docker run -d --name testmail \
  -p 2525:25 -p 1143:143 -p 1110:110 \
  -e MAIL_ADDRESS=test@example.com \
  -e MAIL_PASS=testpass123 \
  boky/postfix   # or any mailserver image with STARTTLS - many exist on Docker Hub

# 2. Start a packet capture on the loopback/docker bridge interface
#    On Mac: capture on the interface Docker uses (often 'bridge100' or lo0)
#    On Windows (Docker Desktop/WSL2): capture inside a debug container
#      attached to the same docker network instead - simpler and identical
#      on both OSes:

docker network create testnet
docker network connect testnet testmail

docker run --rm -it --network testnet --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v "$(pwd)/sample-data:/capture" nicolaka/netshoot \
  tshark -i eth0 -w /capture/scenario1_clean.pcap
```

## Scenario 1 — Clean: STARTTLS + TLS 1.3 + valid cert
While the capture above is running, in another terminal:
```bash
docker run --rm --network testnet nicolaka/netshoot \
  bash -c "echo -e 'EHLO test\nSTARTTLS\nquit' | openssl s_client -starttls smtp -connect testmail:25 -tls1_3"
```
Stop the capture (Ctrl+C). Expected ground truth: STARTTLS=true, TLS 1.3, valid cert.

## Scenario 2 — Weak: force TLS 1.0
Same as above but add `-tls1` instead of `-tls1_3` to the openssl command
(most modern mail servers will reject this — if it's rejected, that itself
is a valid "STARTTLS failed" scenario; if you need a guaranteed TLS 1.0
negotiation for testing, run openssl s_server yourself with `-tls1` and a
self-signed cert instead of using the mail server for this one scenario).

## Scenario 3 — Expired certificate
```bash
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem \
  -days -30 -nodes -subj "/CN=mail.example.com"   # negative days = already expired
openssl s_server -accept 4433 -cert cert.pem -key key.pem -tls1_2
```
Capture a client connecting to this while it's running.

## Scenario 4 — No STARTTLS at all (plaintext)
```bash
docker run --rm --network testnet nicolaka/netshoot \
  bash -c "echo -e 'EHLO test\nMAIL FROM:<a@b.com>\nquit' | nc testmail 25"
```
No TLS handshake should appear in this capture at all.

## After each capture
Move the resulting .pcap into `sample-data/` and note down the expected
values in a simple text file next to it (protocol, STARTTLS true/false,
TLS version, cert validity) - this becomes your test oracle when you
wire up the rule engine and want to confirm findings fire correctly.

If you get stuck on any of these commands or they don't work as written,
tell me the exact error and I'll adjust - I can't run them myself since
this sandbox has no network access, so this part is on you to execute
and report back.