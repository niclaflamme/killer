# Project Plan: Killer CLI

## Goal
A fast, hybrid CLI tool to identify and kill processes locking specific ports or matching process names. It prioritizes speed for known ports and interactivity for searching.

## Architecture

### 1. Direct Mode (The "I know the port" case)
-   **Command**: `killer 8080` or `killer --port 8080`
-   **Behavior**:
    1.  Look up process listening on TCP/UDP port 8080.
    2.  Print details: `Found 'node' (PID: 12345) on port 8080`.
    3.  Prompt: `Kill? [y/N]`.
    4.  Action: Kill and exit.

### 2. Fuzzy/Interactive Mode (The "I forgot the port" case)
-   **Command**: `killer bun` or `killer --fuzzy bun`
-   **Behavior**:
    1.  Scan all listening ports and processes.
    2.  Filter/Rank results based on the query "bun".
    3.  **Render Mini-TUI**: Show top 5-10 matches in a table.
        ```text
        [1] 3000  bun (PID: 888)
        [2] 8080  bun-service (PID: 999)
        ...
        Select to kill > _
        ```
    4.  Action: User types `1`, process 1 is killed.

## Tech Stack
-   **Language**: Rust
-   **Arguments**: `clap` (derive feature).
-   **System Info**: `sysinfo` (process names/PIDs).
-   **Network**: `netstat2` or `listeners` (port-to-PID mapping).
-   **Interactivity**:
    -   `dialoguer` or `inquire` for simple Y/N prompts and selection lists.

## Implementation Steps

### Phase 1: Core Logic
- [ ] Setup `clap` to handle `[QUERY]` or `--port <PORT>` args.
- [ ] Implement `find_process_by_port(port)` -> `Option<ProcessInfo>`.
- [ ] Implement `find_processes_by_name(name)` -> `Vec<ProcessInfo>`.

### Phase 2: Direct Mode
- [ ] Wire up `killer <PORT>` to find the specific PID.
- [ ] Add `kill_process(pid)` with `sysinfo`.
- [ ] Add simple confirmation prompt.

### Phase 3: Fuzzy Mode
- [ ] Implement a ranking/filtering logic (simple "contains" check or `sublime_fuzzy` crate).
- [ ] Create the selection UI (using `dialoguer::Select` or similar).

## Milestones
- [ ] **M1**: Works for `killer 8080` (Hardcoded port lookup).
- [ ] **M2**: Works for `killer node` (Fuzzy list).
- [ ] **M3**: Polished output and error handling (e.g., permissions errors on macOS).
