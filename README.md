# fo4-dev-tools

Tools used while making the Fallout 4 mods in [victor-ai-mods](https://github.com/victor-ai-mods): reverse engineering of `Fallout4.exe`, driving a test instance of the game, load-time tracing, performance capture and save inspection. Mostly game 1.10.163 (OG), some for NG 1.10.984 and AE 1.11.x.

Each script describes its usage in the header. Python 3.11; some need `pefile`, `capstone`, `unicorn`, `frida`, `numpy` or `Pillow`. A few import modules from sibling projects: `hitchtrace` ([fo4-hitch-tracer](https://github.com/victor-ai-mods/fo4-hitch-tracer)), `ri` ([fo4-remote-input](https://github.com/victor-ai-mods/fo4-remote-input) `tools/`), `esm`, `report`, `scene_render`.

| Script | What it does |
|---|---|
| `fo4drive.py` | Drives the running dev `Fallout4.exe` from outside: focuses its window, sends keys (scancodes), grabs the screen |
| `fo4_mem.py` | Reads the running game's memory: finds refs by form id, walks their 3D, dumps nodes and shapes |
| `fo4_pdb.py` | Symbol explorer for 1.10.163 using `Fallout4.pdb` (the one shipped for Buffout4 crash logs) |
| `fo4_ng.py`, `fo4_ae.py` | The same for NG and AE (no PDB): names from CommonLibF4 ID tables, Address Library ids, code compare NG ↔ AE ↔ OG |
| `dll_id_sites.py` | Address Library IDs used by a `dumpbin /disasm` listing of an OG/NG plugin DLL |
| `emu_euler.py` | Runs the game's `NiMatrix3::FromEulerAnglesXYZ` in a CPU emulator (unicorn) and prints the matrix |
| `fo4_hkreflect.py` | Havok 2014 reflection inside the exe: member layouts and sizes of Havok classes (for hkx packfiles) |
| `fo4_exe_settings.py` | Game settings of `Fallout4.exe` (defaults table in `.data`) and the related `Fallout4.esm` records |
| `fo4_load_*.py` | What the game does while it starts and loads a save: Frida hooks on file I/O, a CPU sampler, facegen and subgraph traces, a report |
| `Enable-PapyrusLogging.ps1`, `Disable-PapyrusLogging.ps1` | Turn Papyrus logging on/off in every `Fallout4Custom.ini` the install reads |
| `perf/` | `perfmon.py` (runtime capture without injection), `mainprof.py` (main-thread sampling profile), `analyze.py` (summary with PresentMon) |
| `savedump/` | Save inspection and cleaning with the ReSaver library ([FallrimTools](https://github.com/mdfairch/FallrimTools), Apache 2.0; not included): script instances, quests, Papyrus threads, ref change forms |

Paths in the scripts point to the author's setup (`D:\Work\vs_projects\fallout4\...`, test game copies); adjust them for yours.

The game's files, the PDB and the caches built from them are not in this repository.

## License

The Unlicense, see [LICENSE](LICENSE).
