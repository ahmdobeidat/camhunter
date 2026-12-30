# camhunter

Find hidden Wi-Fi cameras in a room you're staying in, then walk toward them by signal strength.

camhunter listens to Wi-Fi traffic with a monitor-mode adapter. It never joins a network, sends a packet or decrypts anything. It is a single Python file with no dependencies, and it works offline.

![Suspect list, hunt screen and room test, running on simulated devices](docs/screens.png)

> [!IMPORTANT]
> **Early release.** The parser, scoring and interface are tested with synthetic frames and simulated devices. It has not been validated against real cameras yet. Reports from real hardware are very welcome.

> [!WARNING]
> An empty list does not mean the room is clean. Wi-Fi scanning cannot find cameras that record to an SD card, use a cable or mobile data, or are switched off. Always do a torch sweep too. Press `g` in the app for a guide.

## How it works

1. **Scan.** It hops across the 2.4 and 5 GHz channels and scores each device on its maker, its network name and whether it uploads steadily.
2. **Room test.** This doesn't depend on the brand. Video is compressed as differences between frames, so a camera watching you sends more data when you move. For 80 seconds, tones tell you to move or freeze, and camhunter flags devices whose traffic follows you.
3. **Hunt.** It locks onto one device and shows WARMER or COLDER, with beeps that speed up as the signal grows. Mark spots as you walk to see which was strongest.

## Requirements

- Linux, Python 3.10 or later, `iw` and `ip`
- A Wi-Fi adapter that supports monitor mode
- A vendor list from the `hwdata` or `ieee-data` package
- Optional: PipeWire (`pw-play`) for sound

## Usage

```bash
git clone https://github.com/ahmdobeidat/camhunter
cd camhunter
sudo python3 camhunter.py
```

It picks your USB adapter, switches it to monitor mode and restores it when you quit. Use `-i wlan0` to choose an interface (the built-in card loses its connection while in use), or `-b 2` to scan only 2.4 GHz.

| Key | Action |
|---|---|
| `ENTER` | Hunt the selected device |
| `t` | Room test on its channel, or the next untested busy one |
| `SPACE` | Mark a spot while hunting |
| `a` | Show all devices or only suspects |
| `s` | Sound on or off while hunting |
| `r` | Repeat the room test, or reset the hunt |
| `g` | Search guide |
| `b` / `q` | Back / quit |

Turn off Wi-Fi on your own phone first, or it may flag itself.

## Limits

- **False alarms:** smart bulbs and TVs share chips with cheap cameras, and an ordinary device can burst at the wrong moment. Repeat any room test hit.
- **Missed cameras:** constant-bitrate streams and delayed uploads won't follow your movement. Motion-activated cameras may keep sending after you freeze.
- **Fast networks:** your adapter may not decode every data frame. camhunter also counts control frames, which stay readable, but that signal is weaker.
- **Distance:** signal strength is a hint, not a ruler. Walls, bodies and antennas all change it.

## If you find a camera

Don't unplug or handle it. Photograph it, leave the room and call the police, then the hotel or booking site.

## Research behind it

- [SnoopDog](https://arxiv.org/abs/2005.03068): linking a person's movement to sensor traffic
- [SCamF](https://rtcl.eecs.umich.edu/rtclweb/assets/publications/2022/acsac22-heo.pdf) (ACSAC 2022): finding spy cameras in encrypted Wi-Fi
- [CamLoPA](https://arxiv.org/abs/2409.15169): detection from traffic changes as you leave a room
- [Lumos](https://www.usenix.org/conference/usenixsecurity22/presentation/sharma-rahul) (USENIX Security 2022): locating devices by walking the room
- [MotionCompass](https://par.nsf.gov/servlets/purl/10289674) (MobiSys 2021): motion-activated cameras
- [LAPD](https://sunbangjie.github.io/files/LAPD.pdf) (SenSys 2021): lens reflections and how often people miss them

camhunter borrows ideas from these papers. It does not reproduce their systems or their accuracy figures.

If you want a general Wi-Fi mapper, see [trackerjacker](https://github.com/calebmadrigal/trackerjacker).

## Responsible use

This is for checking spaces you are staying in or have permission to check. Laws on capturing wireless traffic vary by country.

## Tests

```bash
python3 -m unittest
```

## License

MIT
