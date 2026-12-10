# Gravestone (Bedrock 1.26.70)

Native LeviLauncher port of Max Henkel's **Gravestone** NeoForge mod
(`gravestone-neoforge-1.0.42+26.4`) for Minecraft Bedrock **1.26.70**
(arm64). Built on the same native-hooking approach as WayTooManyBlocks;
all game addresses are verified 1.26.70 RVAs gated by GNU build-id
`c49cfa3e...`. Other builds are refused.

## Behaviour (matches the Java mod's default server config)

- On death (with `keepInventory` off) the player's main inventory, armor and
  offhand are captured, the inventory is cleared instead of dropping items,
  and a **gravestone block** is placed at the death location (searching
  upward for a replaceable block; dirt is placed underneath when replaceable).
- The player receives an **Obituary** item. Using it prints the death info
  (name, date, location, stack count) in chat.
- **Breaking** the gravestone returns the stored items: main inventory goes
  back to the same slots, armor/offhand are equipped again (swapping out
  whatever is worn, which is dropped), overflow drops at the player.
- Right-clicking (empty hand) a grave prints `<name> died on <date>`.
- Recipe: cobblestone column over dirt row (`C C / DDD`, as in the Java mod).
- Block loot drops the gravestone item (Java drops it only with silk touch;
  this port always drops it). Blast resistance is huge (explosion-proof,
  like the Java block).

## Divergence from the Java mod (v1.1.0)

- **Shape**: the block uses a custom panel geometry converted 1:1 from the
  Java model (dirt base + cobblestone panel). Bedrock material instances are
  per-direction, so sides render cobblestone and top/bottom dirt; facing is
  fixed (no rotation with placement direction) and collision is a single
  panel-sized box. Item textures (gravestone + obituary) are the originals
  from the jar.
- **No ghost entity** (Java default `spawn_ghost=false`): Bedrock native
  entity registration/AI is out of scope for this port. Also no
  name/skull rendering over the grave and no `/restore` command text —
  sneaking while using an Obituary restores that death's items directly
  (and removes the grave + consumes the Obituary), which covers the
  command's purpose.
- Enabled Java options beyond defaults: **sneak-pickup** (sneak + interact
  with a grave collects its items and removes the grave),
  **only-owners-can-break**, **remove-obituary-on-break**, and
  **strict placement** (falls back to replacing the death-position block
  when no replaceable space is found upward).
- Diagnostics: milestone log at `/sdcard/Download/gravestone_diag.txt`
  (also logcat tag `Gravestone`).
- **Persistence**: grave contents are kept in memory exactly (item copies,
  including user data). Across game restarts they are restored from
  `/sdcard/Download/gravestone_deaths.txt` in degraded form (item name,
  count and aux only — enchantments/custom data are lost). Obituaries keep
  working after restart because they store the death-record index in their
  aux value.

## Build

Requires Android NDK r28c. `bash build_release.sh` produces
`dist/Gravestone-1.0.0-arm64-v8a.levipack`.

## Credits

- Original mod: Max Henkel (de/maxhenkel.gravestone), "All rights reserved" —
  assets and gameplay design from `gravestone-neoforge-1.0.42+26.4.jar`.
- Bedrock port: native hooks against `libminecraftpe.so` 1.26.70.
