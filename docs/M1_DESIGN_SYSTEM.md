# NOVAEDGE Public Design System

## Brand

- **Wordmark:** original NOVAEDGE wordmark with a custom geometric N/network
  mark; shipped as inline SVG and an independent `apps/web/src/app/icon.svg`
  favicon.
- **Personality:** precise, calm, technical and trustworthy. Product concepts
  are clearly separated from operating services.
- **Imagery:** original CSS/SVG diagrams only. Infrastructure illustrations
  explicitly state when they are conceptual; no provider logos, customer
  marks, fabricated metrics or stock network maps.

## Color tokens

| Token | Value | Use |
|---|---|---|
| Ink | `#15202b` | Main text and light-surface headings |
| Night | `#111b26` | Hero, dark sections and footer |
| Paper | `#fbfcfa` | Default light surface |
| Surface tint | `#f0f3f1` | Alternating content sections |
| Mint | `#68e0ce` | Primary dark-surface accent and main CTA |
| Mint dark | `#007f74` | Light-surface links and labels |
| Blue | `#4268ef` | Visible focus indicator |
| Warning | `#945c19` | Planned, unavailable and caution state |

Color is never the sole indicator of a feature's availability or an alert.

## Typography and spacing

- System-first sans-serif stack: `Inter, Segoe UI, Helvetica Neue, Arial`.
- Display headings use responsive `clamp()` sizing, medium weight and tight
  tracking; body text uses a readable 1.65–1.85 line height.
- Content width caps at 1,240 px with responsive side gutters.
- Sections use a consistent 58–96 px vertical rhythm, 8 px-based control
  spacing and 8/14/22 px corner radii.
- No remote font download is required.

## Components and interaction

- Semantic button/link variants, availability badges, feature/solution cards,
  section headings, alert/notice blocks, CTA panels, breadcrumbs, responsive
  tables, numbered steps and native disclosure-based FAQs.
- Header supports grouped product mega-menu, solution/resource menus, mobile
  navigation and a native modal search dialog.
- Visible keyboard focus, skip link, labels, Escape behavior and reduced-motion
  styles are provided.
- Forms use browser constraint validation and state plainly that submission is
  neither transmitted nor stored.

## Responsive layout

- Desktop content maximum: 1,240 px.
- Tablet: navigation density and columns adapt around 820 px.
- Mobile: stacked content, collapsible menu and touch-sized controls below
  640 px.
- Intended manual checkpoints: 360, 390, 768, 1024, 1440 and 1920 px.
