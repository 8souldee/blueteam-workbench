---
trigger: always_on
---

# BlueTeam Workbench v2 — Design System ("The Evidence Ledger")

Calm, precise, editorial cyber-defense workbench. Every screen prioritizes legibility, generous breathing room, and instant comprehension over decorative chrome.

## 1. Non-Negotiable Rules
- **Color carries meaning only:** `defender` (cyan/teal), `attacker` (crimson), `ok` (green), `warn` (amber). Everything else stays neutral.
- **Never use color alone:** Pair status color with an icon, word, or pattern (e.g., hatched diagonal stripe on blind-spot ticks).
- **No prohibited tropes:** No gradient blobs, glassmorphism, neon glow, emoji as icons, grids of identical cards, cards inside cards, tracked all-caps labels, decorative scroll-in animation, hover-only actions, or truncated values with no way to read them.
- **Label every simulated result:** Clearly mark synthetic/lab output `"Simulated"`.
- **Safe rendering:** Never use `dangerouslySetInnerHTML`. Never load remote content from emails or make IOCs clickable links.
- **Zero external CDNs:** Only the optional Gemini API call leaves the origin. Fonts are Latin `woff2`-only, inlined.

## 2. Themes (Light, Dark, System)
Apply `data-theme="light" | "dark"` on `<html>` **before first paint** and keep `<meta name="theme-color">` synchronized (`#F5F7F9` light, `#000000` dark).

| Token | Light | Dark | Contrast vs surface |
|---|---|---|---|
| `--v2-canvas` | `#F5F7F9` | `#000000` | Background |
| `--v2-rail` | `#ECEFF3` | `#05070A` | Nav rail |
| `--v2-surface` | `#FFFFFF` | `#0A0E14` | Primary panel |
| `--v2-hover` | `#E7ECF2` | `#161F2D` | Interactive hover |
| `--v2-border-subtle` | `#E1E6ED` | `#182230` | Dividers |
| `--v2-border-default` | `#CBD3DE` | `#253348` | Panel borders |
| `--v2-border-strong` | `#7A8699` | `#56708F` | Active / focus edge |
| `--v2-text-primary` | `#111722` | `#EAF0F7` | 17.96:1 / 16.86:1 (AA) |
| `--v2-text-secondary` | `#3E4859` | `#A8BBD0` | 9.23:1 / 9.84:1 (AA) |
| `--v2-text-muted` | `#566073` | `#8497B0` | 6.33:1 / 6.48:1 (AA) |
| `--v2-defender` | `#00647A` | `#4DD4EC` | 6.77:1 / 11.00:1 (AA) |
| `--v2-attacker` | `#B4163C` | `#FF6681` | 6.73:1 / 6.88:1 (AA) |
| `--v2-ok` | `#0A663B` | `#35D98A` | 7.06:1 / 10.54:1 (AA) |
| `--v2-warn` | `#854D00` | `#FFB020` | 6.87:1 / 10.58:1 (AA) |

- **Light:** Soft floating shadow (`--v2-shadow-float`) on overlays, dialogs, and sheets only.
- **Dark:** Surface steps and crisp borders only — zero drop shadows.
- Old sky and coral colors (`--v2-series-5`, `--v2-series-6`) are reserved **strictly for chart series**.

## 3. Typography (IBM Plex, Latin woff2 only)
- **Sans (`--v2-font-sans`):** UI, buttons, navigation, tables, labels (weights `400`, `500`, `600`).
- **Serif (`--v2-font-serif`):** Page titles, case narratives, and executive reports (weights `400`, `600`).
- **Mono (`--v2-font-mono`):** Evidence only — hashes, IPs, domains, PIDs, ports, timestamps, raw log lines (weights `400`, `500`).
- **Scale:** `12px`, `13px`, `14px`, `16px`, `20px`, `28px`, `36px`. **Nothing under `12px`.**
- Always enable `font-variant-numeric: tabular-nums` and cap prose at `72ch`–`75ch`.
- Import only Latin `.woff2` files via custom `@font-face` in `src/styles/fonts.css` to keep `dist/index.html` `<= 900 KB`.

## 4. Spacing, Shape & Touch Targets
- **Spacing:** `4px` grid (`--v2-sp-1` = 4px through `--v2-sp-12` = 48px).
- **Radius by role:** `6px` controls (`--v2-radius-control`), `10px` panels (`--v2-radius-panel`), `16px` sheets & dialogs (`--v2-radius-sheet`).
- **Touch targets:** Minimum `36px` desktop, **`44px` below `860px`**.

## 5. Signature Element: The Incident Ribbon
- A persistent strip displaying all 27 incident events in chronological order.
- Events invisible to currently enabled sensors render with a **diagonal hatch** (`repeating-linear-gradient`). Turning a sensor on lifts the hatch.
- Contained events turn `--v2-ok`. Clicking any tick selects and opens that event in the Inspector.
- Appears full-size on Home and Brain, and compact inside the slim header. Put visual boldness here and keep surrounding chrome quiet.

## 6. Motion
- Only animate `transform`, `opacity`, and `clip-path`. Motion must explain origin, destination, or state change.
- Durations: `120ms` press/hover, `200ms` popovers/view changes, `320ms` panels/sheets (exits `70%`).
- Easings: enter `cubic-bezier(0.2, 0.8, 0.2, 1)`, exit `cubic-bezier(0.4, 0, 1, 1)`.
- Respect `@media (prefers-reduced-motion: reduce)`: opacity only, no autoplay.

## 7. Structure & Accessibility
- 6 top-level areas: `Home`, `Brain`, `Investigate`, `Respond`, `Harden`, `Toolbox`. Sentinel AI is a side panel available everywhere.
- Mobile (`< 860px`): bottom bar (`Home`, `Brain`, `Investigate`, `Respond`, `More`), bottom sheets, stacked evidence rows (no horizontal table scrolling for primary evidence), safe-area insets.
- Every view has one primary action, visible `:focus-visible` rings, keyboard navigation (`j/k`, `Enter`, `Esc`, `?`), and designed empty/loading/error/success states.
- Preview and validate every design change at `#/styleguide` in **both Light and Dark themes** at `390px`, `820px`, and `1440px` (`0px` horizontal overflow at `360px`).
