# Chat26 style guide

The look and layout rules for the admin console, the web chat client and the
widget. The tokens and helpers live in [`styles/_ds.scss`](styles/_ds.scss);
the widget repeats the colour tokens in `projects/widget/src/styles.css`
because it renders in its own shadow root, and the products site
(`site/index.html`) follows the same scale and palette in plain CSS.

## Principles

- **Calm.** Neutral surfaces, one accent colour, no decoration that carries no meaning.
- **Room to breathe.** Space separates things before lines and boxes do. When a
  screen feels busy, add space before adding borders.
- **One primary action per view.** One filled button; everything else is outlined or text.
- **Status is never colour alone.** Every state has an icon and a word as well.
- **The same thing looks the same everywhere.** Use a token or a helper class,
  not a one-off value.

## Spacing

An 8px scale with a 4px half-step. Use the tokens; never write a pixel value
for spacing in a component.

| Token          | Size | Use                                        |
| -------------- | ---- | ------------------------------------------ |
| `--ds-space-1` | 4    | Icon to its label, title to its subtitle   |
| `--ds-space-2` | 8    | Inside compact controls, between chips     |
| `--ds-space-3` | 12   | Table cell padding, between buttons        |
| `--ds-space-4` | 16   | Between fields and list rows               |
| `--ds-space-5` | 24   | Card padding, between groups in a card     |
| `--ds-space-6` | 32   | Page padding (desktop), large card padding |
| `--ds-space-7` | 48   | Bottom of a page                           |
| `--ds-space-8` | 64   | Rarely: empty states                       |

Vertical rhythm, by relationship rather than size. Prefer these:

| Token              | Size              | Between                                                 |
| ------------------ | ----------------- | ------------------------------------------------------- |
| `--ds-stack-tight` | 8                 | A label and its value                                   |
| `--ds-stack`       | 16                | Fields, rows, paragraphs                                |
| `--ds-stack-loose` | 24                | Groups within a card, a subtitle and the content        |
| `--ds-section`     | 40 (32 on mobile) | Sections, rows of cards, the page title and the content |
| `--ds-page-pad`    | 32 (16 on mobile) | The page edge and the content                           |

Rules of thumb:

- Space **above** a heading is larger than the space below it, so the heading
  belongs to what follows.
- Related things are closer together than unrelated things. If two gaps are
  equal, the reader can't tell what belongs together.
- Form fields: 16px between one field's hint and the next field's label.
- Chat: 4px between messages from the same sender, 16px when the sender changes.

## Type

System UI font, 15/24 body text.

| Token        | Size / line | Weight | Use                             |
| ------------ | ----------- | ------ | ------------------------------- |
| `--ds-h1`    | 28/36       | 600    | Page title (one per page)       |
| `--ds-h2`    | 20/28       | 600    | Section heading, product name   |
| `--ds-h3`    | 16/24       | 600    | Card title, conversation title  |
| `--ds-body`  | 15/24       | 400    | Everything else                 |
| `--ds-small` | 13/20       | 400    | Help text, timestamps, metadata |
| `--ds-label` | 13/20       | 500    | Table headings, field labels    |

- Sentence case everywhere: "Data retention", not "Data Retention".
- Long prose (`.ds-prose`) is capped at 72 characters a line.
- Numbers that line up in columns use `.ds-num` (tabular figures).
- Identifiers (JIDs, hosts, hashes) use `.ds-mono`.

## Colour

| Token                                                        | Use                                                      |
| ------------------------------------------------------------ | -------------------------------------------------------- |
| `--ds-page`                                                  | The page background                                      |
| `--ds-surface`                                               | Cards, dialogs, panels                                   |
| `--ds-surface-raised`                                        | Hover and selected rows, received chat bubbles           |
| `--ds-border`                                                | Card edges, dividers, table rules                        |
| `--ds-text` / `--ds-text-2`                                  | Primary and secondary text (both at least 4.5:1)         |
| `--mat-sys-primary`                                          | The accent: primary buttons, links, focus, sent messages |
| `--ds-good`, `--ds-warning`, `--ds-serious`, `--ds-critical` | Status only, always with an icon and a label             |
| `--ds-series-1..3`                                           | Chart series, in that order                              |

Light and dark come from the same tokens through `light-dark()`. Never write a
colour for one mode only.

## Components

**Cards** (`.ds-card`): 12px radius, a hairline border, a faint shadow, 24px
padding (`.ds-card-lg`: 32px). A title (`.ds-card-title`), an optional
subtitle (`.ds-card-subtitle`), then the content 24px below. Don't nest cards;
use a fieldset or a divider inside one.

**Page header:** the `h1` (`--ds-h1`), status or version beside it, page
actions on the right, then 40px to the content.

**Forms** (`.ds-form`): one column, fields at full width up to 720px, 16px
between fields. Help goes in the field's hint, not in a paragraph above it.
Group related fields in a fieldset with a legend. Actions (`.ds-actions`)
sit 24px below the last field, right-aligned, with the primary action last.

**Tables** (`.ds-table`): 12px cell padding, 13px medium-weight headings in
secondary text, a hairline between rows, no vertical rules. Right-align
numbers. An empty table says so in a row ("No bans.").

**Buttons:** filled for the one primary action, outlined for secondary, text
for low-emphasis and inline actions. Destructive actions are confirmed in a
dialog that names what will happen.

**Dialogs:** a title that says what the dialog does, 24px padding, actions at
the bottom right.

**Layout helpers:** `.ds-stack`, `.ds-stack-tight` and `.ds-stack-loose` lay
children out vertically with the matching gap; `.ds-cluster` lays them out in
a wrapping row.

## Accessibility

- Text contrast at least 4.5:1 (3:1 for large text and UI edges), in both modes.
- Every interactive element shows the focus ring (`:focus-visible`, 2px accent).
- Touch targets at least 44 by 44px on mobile.
- Motion is cut to nothing for people who ask for reduced motion.
- Screen-reader-only text uses `.ds-sr-only`.

## Theming

Everything is a CSS custom property. An embedding page re-themes the client by
overriding `--ds-*` and Material's `--mat-sys-*` variables on the host
element; a build-time brand changes `$primary` and `$tertiary` in `_ds.scss`.

## Using it

```scss
// application styles.scss
@use 'ds';
@include ds.global();
```

Build and test: `npx ng build design-system`, `npx ng test design-system --watch=false`.
