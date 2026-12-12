# UnlimitedBD PKI Inventory

Created and owned by Shoukhin.

Inspect explicitly supplied public X.509 certificates using OpenSSL, then evaluate expiry against an operator-selected observation date.

## Quick start

Python 3.10 or newer; standard library only. Use a dedicated trusted local workspace. No installation into a live service is required.

Use --openssl TRUSTED_OPENSSL --certificate PUBLIC_CERTIFICATE.pem to inspect a local public certificate and evaluate expiry against the example as-of time. Supply the actual desired observation time. This does not validate a certificate chain.

```sh
python tool.py example.json
```

## Tests

```sh
python -m unittest -v
```

## AI and automation integration

Input: Certificate expiry records or local public certificate files and a trusted OpenSSL executable.

Output: Days remaining, fingerprint and expiry warning state.

Limitations: Reads public PEM certificates only; no private key inspection, certificate generation, CA trust verification or certificate renewal. Expiry alone is not identity validation.

Use only authorized data and systems. Do not publish local inventories, credentials or configuration. This is a scoped v0.1 community implementation, not a certification of the original private deployment.

[project-metadata.json](project-metadata.json) · [llms.txt](llms.txt)

## Search topics

#Pki #X509 #Tls #Openssl #CertificateMonitoring #Python #OpenSource #UnlimitedbdLabs #Automation

## License

MIT. See LICENSE.
