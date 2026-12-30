# Gravestone

Native mod for **Minecraft Bedrock 1.26.71** (arm64, LeviLauncher/PreLoader).
When you die, your items are kept safe in a gravestone at your death location
instead of scattering on the ground.

## Features

- **Death grave** — on death (with `keepInventory` off), your main inventory,
  armor and offhand are captured, nothing drops on the floor, and a
  gravestone is placed at your death spot (dirt underneath). You receive an
  **Obituary** item pointing at that grave.
- **Claim your items**
  - *Sneak + right-click* the grave: items return to your inventory
    (stacking into matching stacks first, then empty slots; armor is
    re-equipped, offhand restored).
  - *Break* the grave: same return behavior.
  - Standing right-click does nothing. Only the grave's owner can break it.
- **Silk Touch** — mining the gravestone with Silk Touch also drops the
  gravestone block itself on the ground.
- **Persistence** — grave contents survive full game restarts and world
  save & quit / re-entry (stored in app-internal storage).
- **Crafting** — two cobblestone over three dirt (`C C / DDD` in the crafting
  grid) crafts a gravestone.
- Works with `/give`, `/fill` and `/setblock` (`minecraft:gravestone`) and
  with the Obituary item (`minecraft:gravestone_obituary`).

## Install

1. Import `Gravestone-1.0.1-arm64-v8a.levipack` in LeviLauncher
   (Minecraft Bedrock 1.26.71, arm64).
2. Launch the game and enter a world.

## Building

Builds run on GitHub Actions: pushing a `v*` tag (or manual dispatch)
compiles with Android NDK r28c and publishes the `.levipack` on the GitHub
release. The workflow file is in `.github/workflows/build.yml`.

## Notes

- The gravestone is intentionally **not** listed in the creative inventory —
  craft it or use commands.
- Grave contents persist across restarts in degraded form (item, count and
  variant are kept; enchantments/custom names on stored items are not).
