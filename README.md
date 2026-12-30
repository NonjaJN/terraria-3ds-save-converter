# Terraria 3DS → PC Save Converter

> **AI Disclosure:** This tool (including the binary format reverse-engineering, converter scripts, and documentation) was generated entirely with AI as an experiment to test how far AI has come. Use at your own discretion and **always keep backups** of your original 3DS and PC save files before running it.

Convert **Nintendo 3DS Terraria** worlds (`.w`) and characters (`.p`) into playable **PC Terraria** worlds (`.wld`) and characters (`.plr`).

- **Zero dependencies** — works with standard Python 3.8+ (`terraria_3ds_to_pc.py`, pure-Python AES-128-CBC built in) **or** Node.js 16+ (`terraria_3ds_to_pc.js`).
- **Supports both 3DS world sizes:**
  - **Normal / Micro (`1750 × 900`)**: Centered as a floating island inside a standard PC Small (`4200 × 1200`) world with a 2-tile-thick U-shaped Stone border sealing the oceans and Underworld lava (disable with `--no-border`), and sky builds kept safely inside the playable area.
  - **Expanded (`4200 × 1200`, New 3DS)**: Mapped 1:1 into a PC Small (`4200 × 1200`) world.
- **Preserves:**
  - All terrain, buildings, walls, water/lava/honey, slopes, half-bricks, actuators, actuated blocks, and red/blue/green wiring
  - All chests & items (automatically removes or replaces 3DS-exclusive item IDs `> 2748`)
  - All signs & tombstones
  - All mannequins with equipped armor (automatically upgraded to Display Dolls by PC Terraria 1.4.x)
  - All town NPCs, their names, and their homes
  - World progression (Hardmode, Crimson/Corruption, smashed altars, Hardmode ore tiers, defeated bosses/events)
  - Full player stats, appearance/colors, armor, vanity, accessories, inventory, coins, ammo, Piggy Bank, Safe, and bed spawn points linked to converted worlds

---

## Step 1: Dump Decrypted ExtData on Your 3DS

> **Important:** Terraria 3DS stores worlds and characters in **ExtData** (not regular save data). Raw files copied straight from `Nintendo 3DS/<ID0>/<ID1>/extdata/...` (`00000001`, `00000003`, `00000007`, etc.) are **console-encrypted** and cannot be read directly.

1. Open **Checkpoint** (or **JKSV**) on your modded 3DS.
2. In Checkpoint, press **X** to switch from *Saves* to **ExtData**.
3. Select **Terraria** and create a backup.
4. Copy the backup folder from `sdmc:/3ds/Checkpoint/extdata/...` to your PC. Inside you should see `.w` (world) and `.p` (player) files.

---

## Step 2: Run the Converter

### Using Python (recommended, zero `pip install` needed)

```bash
# Convert every .w and .p file in a Checkpoint ExtData backup folder:
python terraria_3ds_to_pc.py --batch ./your_extdata_folder --out ./pc_converted

# Convert a specific world and player (automatically links the player's bed spawn point):
python terraria_3ds_to_pc.py --world Crimworld.w --player NinjaY54.p --out ./pc_converted
```

### Using Node.js (alternative, zero `npm install` needed)

```bash
node terraria_3ds_to_pc.js --batch ./your_extdata_folder --out ./pc_converted
```

### Useful Options

| Flag | Description |
| :--- | :--- |
| `--batch <dir>` / `-b` | Convert all `.w` and `.p` files found inside a folder |
| `--world <file.w>` / `-w` | Convert a single 3DS `.w` world file |
| `--player <file.p>` / `-p` | Convert a single 3DS `.p` player file |
| `--out <dir>` / `-o` | Output directory (default: `./pc_converted`) |
| `--no-border` | Omit the default 2-tile-thick U-shaped Stone border around floating-island worlds (allows oceans/lava to drain into the void) |
| `--replace-invalid <id>` | Replace 3DS-exclusive items (`> 2748`, e.g., Ocram/Lepus/Turkor items, Heart Arrows) with a specific PC Item ID instead of removing them (e.g., `42` for Sand, `2` for Dirt; default `0` = remove) |
| `--all-bosses` | Force all 1.2.4.1 boss/event flags and Hardmode to defeated/enabled |

---

## Step 3: Load in PC Terraria

1. Copy the generated `.wld` file(s) from `pc_converted/Worlds/` into:
   - **Windows:** `Documents\My Games\Terraria\Worlds\`
   - **macOS:** `~/Library/Application Support/Terraria/Worlds/`
   - **Linux:** `~/.local/share/Terraria/Worlds/`
2. Copy the generated `.plr` file(s) from `pc_converted/Players/` into the matching `Players/` folder.
3. Keep a backup copy of the converted files before launching — PC Terraria 1.4.x loads the v102 (1.2.4.1) format natively and automatically upgrades it to the latest PC format when you save & exit.

---

## How It Works
Terraria 3DS was ported by Codeglue on top of Terraria 1.2.4.1. This tool parses Codeglue's custom binary `.w` (header + continuous 7-bit RLE tiles + `5678`-delimited chests/signs/mannequins/NPCs) and `.p` (flat stats + 16-bit item slots + banks + spawn points) formats, translates them into PC Terraria v102 (1.2.4.1) `.wld` and AES-128-CBC encrypted `.plr` files, and lets modern PC Terraria handle the upgrade to 1.4.x automatically.
