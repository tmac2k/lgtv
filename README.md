# lgtv

Control LG webOS smart TVs (roughly 2014 and newer) from the command line.
A single Python file using only the standard library, so it runs on Linux, macOS and Windows with Python 3.8+.

Not affiliated with LG Electronics.

## Install

```sh
./install.sh            # symlink lgtv.py to ~/.local/bin/lgtv (set PREFIX to change)
./uninstall.sh          # remove it; add --purge to also delete saved TVs and pairing keys
# or: pipx install .
# or just copy lgtv.py somewhere on your PATH and make it executable
```

`install.sh` links to the checkout, so `git pull` updates the installed command.
An existing non-symlink `lgtv` in the target directory is kept as `lgtv.bak`.

## Setup

1. Turn the TV on and connect it to the same network as your computer.
2. On the TV, enable network control. The setting name varies by model:
   *Settings → General → Devices → External Devices → TV On With Mobile* (or *Mobile TV On*),
   and for `wake`, *Turn on via Wi-Fi* / *Wake-on-LAN*.
3. Find the TV:
   ```sh
   lgtv discover
   ```
   This listens for SSDP replies. Host firewalls such as ufw often drop those, so if none
   arrive it scans your local /24 for port 3001 and lists hosts with an LG certificate.
   If nothing shows up, look up the TV's IP in its network settings or your router.
4. Pair, then accept the prompt on the TV screen:
   ```sh
   lgtv pair 192.168.1.50 --name living-room
   ```
   This saves the TV's address, pairing key, certificate fingerprint and MAC address (for `wake`).
   Older TVs that only accept unencrypted connections need `--insecure` (see Security).

## Usage

```sh
lgtv off
lgtv wake
lgtv vol 15
lgtv volup | voldown | mute | unmute
lgtv toast "Dinner's ready"
lgtv apps                    # list app ids
lgtv launch netflix
lgtv inputs                  # list input ids
lgtv input HDMI_2
lgtv home | back
lgtv button UP UP ENTER      # UP DOWN LEFT RIGHT ENTER BACK HOME MENU EXIT PLAY PAUSE INFO RED GREEN ...
lgtv raw ssap://audio/getVolume
lgtv raw ssap://system.launcher/launch '{"id":"youtube.leanback.v4"}'
```

Run `lgtv <command> -h` for details.

### Several TVs

```sh
lgtv pair 192.168.1.51 --name bedroom
lgtv tvs                     # * marks the default
lgtv default bedroom
lgtv --tv living-room off    # or LGTV_TV=living-room
lgtv forget bedroom
```

`--host IP` (or `LGTV_HOST`) targets a TV by address.

## Configuration

Settings are stored in `$XDG_CONFIG_HOME/lgtv/config.json` (default `~/.config/lgtv/config.json`,
or `%APPDATA%\lgtv\config.json` on Windows). Override with `LGTV_CONFIG`.
The file holds pairing keys and is created readable only by you.

## Security

- **Pairing key = full control.** Anyone with the key in `config.json` can control the TV without an
  on-screen prompt, so the file is created readable only by you. To revoke a key, remove the device under
  the TV's connected-device / mobile settings, or reset them.
- **Certificate pinning.** TVs use self-signed certificates, so lgtv records the certificate's
  SHA-256 fingerprint when pairing and refuses to connect if it changes. A mismatch can mean someone on
  your network is intercepting traffic. If the TV legitimately changed (e.g. after a firmware update or
  reset), run `lgtv pair` again.
- **Encryption.** Only the encrypted port 3001 is used. Older TVs that only offer plain port 3000 need
  `lgtv pair --insecure`, and the key is then sent unencrypted on every connection.
- **Permissions.** lgtv asks the TV for a broad set of permissions so `raw` can reach most of the API,
  which also means a leaked key exposes all of them.
- **Discovery** only lists devices that answer as webOS TVs and only fetches their description from
  the answering IP over plain HTTP. Text from the network is stripped of control characters before
  printing.

## Notes

- LG's widely copied signed "test" app manifest is blacklisted on current firmware
  ("blacklisted certificate detected"). lgtv pairs with an unsigned manifest instead.
- Some endpoints (e.g. software info) return 401 for unsigned clients.

## Development

```sh
python3 -m unittest discover -s tests
```

## License

MIT
