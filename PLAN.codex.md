# Confirmation modal plan

## Goal
- Replace the stdin y/n prompt in `--fuzzy` with a ratatui confirmation modal.

## Scope
- TUI-only change for the fuzzy list.
- Keep `--port` prompts as-is for now.

## Approach
- Introduce a small modal state in the TUI loop (e.g., `enum UiMode { Table, Confirm }`).
- On Enter in the table, open a centered modal showing the selected process label.
- While modal is open, disable table navigation and route keys to the modal:
  - `y` / Enter = confirm kill
  - `n` / Esc / q = cancel
- Render modal as a centered `Block` with borders and two buttons (`Yes`, `No`).

## Steps
1. Add a `UiMode` enum and store current selection in modal state.
2. Render the modal overlay when in `Confirm` mode.
3. Handle modal key events and return selection/None accordingly.
4. Keep existing Cancel row behavior intact.

## Acceptance criteria
- Enter on a candidate opens a confirmation modal.
- Modal blocks table navigation until resolved.
- Yes kills the process; No returns to the table.
