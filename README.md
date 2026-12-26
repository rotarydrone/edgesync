# edgesync

Research proof of concept demonstrating recovery of Microsoft Edge sync data (passwords, history, bookmarks, open tabs) over the air, using the undocumented Microsoft Edge Sync APIs.  

Researched and developed with assistance from GLM-5.3 through reverse engineering msedge binaries and analyzing traffic captures from mitmproxy. 

## Usage

Install dependencies: 

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
```

```sh
# defaults to device-code auth flow to request tokens 
python3 edgesync.py -v

# use a refresh token for a compatible FOCI client 
python3 edgesync.py -v -r $refresh_token 

# use an ESTSAUTH* cookie to request tokens 
python3 edgesync.py -v -c $cookie --out-dir sync_out
```

## Output

Sync data is written as one JSON file per datatype, written only when non-empty:

| File | What's inside |
| --- | --- |
| `passwords.json` | the goods: usernames, passwords, origins, metadata |
| `history.json` | visit times, URLs, page titles |
| `session.json` | open tabs ("session" is the Sync API's name for the datatype, not browser sessions (unfortunately :) ) ) |
| `bookmark.json`, `autofill.json`, `preference.json`, `webauthn_credential.json`, ... | other datatypes: ids, URLs, strings, timestamps |
| `datatype_<number>.json` | datatypes without a known name, keyed by field number |
| `keys.json` | the recovered keystore and Nigori data keys (base64) |

## How it works

This is mostly just the Chromium Sync protocol: the same `GetUpdates` protobuf feed and Nigori key hierarchy that Chrome uses, which is well documented and open-source. Edge changes two things:
- Sign-in goes through Microsoft OAuth (the first-party Edge client on Entra/MSA) instead of a Google account. 
- The sync key isn't derived from your account password, but is instead inside the feed wrapped as a Microsoft Information Protection license, so you redeem that license with Azure Rights Management to unwrap the actual key.

The simplified flow:

1. **Auth.** Sign in as the Edge client over Microsoft OAuth (device code, a FOCI refresh token, or an `ESTSAUTH*` cookie). That one sign-in also yields an Azure Rights Management (AADRM) token from the same refresh token, so there's no second prompt.
2. **Download.** A read-only `GetUpdates` call to the Edge sync endpoint pulls the encrypted entities for the requested datatypes, with `need_encryption_key` set so the keystore key rides along in the same response.
3. **Unwrap the keystore key.** Arrives as `{data, license}`, where `license` is a MIP publishing license. POST the license to AADRM's `enduserlicenses` endpoint to get a 32-byte content key, then decrypt `data` with `MICROSOFT.CBC4K` (AES-256-CBC, IV = `AES-ECB(key, 0)`).
4. **Unwrap the keybag.** Derive the Nigori keystore key with PBKDF2-HMAC-SHA1 over the base64 of that keystore key, and use it to open the Nigori keybag (the set of data keys).
5. **Decrypt.** The keybag's data keys decrypt the passwords and every other entity (standard Chromium Nigori v1: AES-CBC plus an HMAC). Entities that came back encrypted decrypt to a full `EntitySpecifics`, so each one reports its own datatype.

### Over the wire

```mermaid
sequenceDiagram
    autonumber
    participant C as edgesync
    participant E as Entra ID
    participant S as Edge Sync
    participant R as AADRM

    Note over C,E: one sign-in, Edge client id ecd6b820-...
    C->>E: OAuth to login.microsoftonline.com (device code, FOCI refresh token, or ESTSAUTH* cookie)
    E-->>C: sync access token + refresh token
    C->>E: refresh-token grant for scope aadrm.com/user_impersonation
    E-->>C: AADRM access token (no second prompt)

    Note over C,S: read-only download
    C->>S: POST GetUpdates to edge.microsoft.com (datatypes, need_encryption_key=true)
    S-->>C: encrypted entities + keystore key as {data, license}

    Note over C,R: unwrap the keystore key
    C->>R: POST api.aadrm.com/my/v2/enduserlicenses (SerializedPublishingLicense = license)
    R-->>C: AccessGranted, 32-byte content key (MICROSOFT.CBC4K)
    Note over C: decrypt data, derive keys, decrypt entities - all local
```

### Key-unwrap chain

Everything besides initial content-key retrieval runs locally:

```mermaid
flowchart TB
    subgraph A["1. unwrap keystore key"]
        direction LR
        D["data: CBC4K ciphertext"] --> C1["AES-256-CBC + PKCS#7"]
        L["license: MIP publishing license"] -->|"POST AADRM enduserlicenses"| CK["content key (32B, AES-256)"]
        CK --> C1
        CK --> IV["IV = AES-ECB(key, zero block)"] --> C1
        C1 --> KS["keystore key (raw bytes)"]
    end
    subgraph B["2. derive the Nigori key"]
        direction LR
        PP["passphrase = base64(keystore key)"] --> KDF["PBKDF2-HMAC-SHA1<br/>salt c7cafb23..., iters 1003/1004<br/>enc + mac key (16B each)"] --> KNK["keystore Nigori key"]
    end
    subgraph C["3. open keybag and decrypt"]
        direction LR
        KBIN["NigoriSpecifics.encryption_keybag"] --> OPEN["verify HMAC-SHA256,<br/>AES-128-CBC decrypt"]
        OPEN --> DK["keybag: data keys by name"] --> ENT["decrypt entity blobs<br/>(Nigori v1)"] --> OUT["plaintext specifics:<br/>passwords, history, tabs, ..."]
    end
    KS --> PP
    KNK --> OPEN
```

## About Passkeys

I didn't take this far yet. At an initial glance, recovery looks non-trivial because you can only coax them out of Microsoft's cloud enclave through a PIN-gated device-registration flow that is rate-limited (so a wrong attempt risks borking that key for any new device). I still don't recommend using non-hardware-bound passkeys for anything you care about.

## References

Open-source work this research leaned on:
- **Chromium** ([`components/sync`](https://source.chromium.org/chromium/chromium/src/+/main:components/sync/)) for Chrome's sync protocol 
- **protobuf / grpcio-tools** ([repo](https://github.com/protocolbuffers/protobuf)) for compiling the sync `.proto` schema.
- **Unit42 Google Authenticator teardown** [https://unit42.paloaltonetworks.com/passwordless-authentication/](https://unit42.paloaltonetworks.com/passwordless-authentication/) for prior research into sync'd Google Password Manager passkeys 