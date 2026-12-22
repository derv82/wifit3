# Flamejob

The Flamejob vault tool sends a capture's WPA hashes to a [flamejob](https://github.com/nc-intezra/flamejob)
server (a distributed hashcat job queue), runs one straight (`-a 0`) job on a wordlist that is
already on the server, and polls until the server cracks the key or the wordlist runs out. A
recovered key is saved to the Vault, the same as with CPU Crack, Hashcat and Hashtopolis.

## Setup

1. **API key.** In the flamejob dashboard, create an API key (`fj_…`). Its user needs the
   operator role or higher: the tool creates hashlists, uploads hashes, submits and cancels jobs,
   lists files and reads cracked plaintext.
2. **Configure in wifit3.** Open the Flamejob modal from the Vault or from Preferences (≡ next to
   the auto-crack dropdown). Enter:
   - the server URL, e.g. `http://192.168.1.10:8443` (flamejobd's `bind`)
   - the API key
   - a CA bundle (PEM), only for an `https://` server with a private or enterprise CA

   Then press Test / Refresh and choose a wordlist.

## Wordlists

wifit3 only lists the server's files of kind `wordlist`; it never uploads one. To add a wordlist,
upload it from the flamejob dashboard, then press Test / Refresh.

## Sensitive hashlists

"Keep off cloud GPUs" (on by default) creates the hashlist as `sensitive`: flamejob never
dispatches its chunks to a cloud-backed agent pool, and the autoscaler does not burst for it.
Turn it off only if you are fine with the capture's hashes leaving your own hardware.

## FT-PSK

Only `WPA*01` (PMKID) and `WPA*02` (EAPOL) lines are uploaded. FT-PSK lines (`WPA*03`, `WPA*04`)
are not: hashcat 7.1.2 rejects them under mode 22000. A capture with only FT-PSK lines doesn't
offer Flamejob, and auto-crack skips it there.

## Behaviour

| flamejob job state | wifit3 shows |
|---|---|
| `queued`, `assigned` | Waiting for an agent |
| `running`, `paused` | Running / Paused, with the job's progress |
| `completed` | Cracked, with the key |
| `exhausted` | Cracked if any line cracked, otherwise Not found (the wordlist) |
| `cancelled` | Stopped |
| `error` | Error; the reason is on the job's diagnosis in the flamejob dashboard |

flamejob only marks a job `completed` when every uploaded line cracks. An M1+M2 line can carry a
client's wrong password and never crack, so a cracked AP often ends `exhausted` with its key.

- **Stop** cancels the job on the server. The hashlist and any cracks stay there.
- **Restart.** A job that is running when wifit3 closes resumes polling on the next start. If the
  server URL changed in between, the job ends with an error rather than polling the new server.
- **Server down.** An unreachable server (or an HTTP 502/503/504 from a proxy in front of it)
  keeps the job running and retries every 5 seconds. Errors the server reports (bad key, missing
  permission) end the job with the server's message.
- **API key storage.** The key is stored only in `config.toml`. Jobs record the server URL,
  wordlist and the server's job and hashlist ids, never the key.
