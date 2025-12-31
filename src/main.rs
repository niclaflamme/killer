use anyhow::{anyhow, Context, Result};
use clap::{ArgGroup, Parser};
use crossterm::{
    event::{self, Event, KeyCode},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use fuzzy_matcher::FuzzyMatcher;
use fuzzy_matcher::skim::SkimMatcherV2;
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState, get_sockets_info};
use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid as NixPid;
use ratatui::{
    prelude::*,
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState},
};
use std::collections::{BTreeSet, HashMap};
use std::io::{self, Write};
use std::time::Duration;
use sysinfo::{Pid, PidExt, ProcessExt, System, SystemExt, Uid, User, UserExt};

const MAX_RESULTS: usize = 50;

#[derive(Parser, Debug)]
#[command(
    name = "killer",
    version,
    about = "Find and kill processes by port or fuzzy query"
)]
#[command(
    group(
        ArgGroup::new("mode")
            .required(true)
            .multiple(false)
            .args(&["port", "fuzzy", "port_arg"])
    )
)]
struct Args {
    #[arg(long)]
    port: Option<u16>,
    #[arg(long, value_name = "QUERY")]
    fuzzy: Option<String>,
    #[arg(value_name = "PORT", value_parser = clap::value_parser!(u16))]
    port_arg: Option<u16>,
    #[arg(long, help = "Send SIGKILL instead of SIGTERM")]
    force: bool,
}

#[derive(Clone)]
struct Candidate {
    pid: u32,
    ports: String,
    name: String,
    user: String,
    cpu: f32,
    mem_kb: u64,
    cmdline: String,
    score: i64,
}

struct ProcessSummary {
    pid: u32,
    name: String,
    cmdline: String,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args = Args::parse();

    let port = args.port.or(args.port_arg);

    match (port, args.fuzzy) {
        (Some(port), None) => handle_port(port, args.force),
        (None, Some(query)) => handle_fuzzy(query, args.force),
        _ => Err(anyhow!(
            "exactly one of --port, --fuzzy, or PORT is required"
        )),
    }
}

fn handle_port(port: u16, force: bool) -> Result<()> {
    let pids = find_listening_pids_by_port(port)?;
    if pids.is_empty() {
        println!("not found");
        return Ok(());
    }

    let mut system = System::new_all();
    system.refresh_processes();
    let mut summaries: Vec<ProcessSummary> = pids
        .into_iter()
        .map(|pid| process_summary(&system, pid))
        .collect();

    summaries.sort_by(|a, b| a.pid.cmp(&b.pid));

    let selection = if summaries.len() == 1 {
        Some(0)
    } else {
        select_process_from_port_list(&summaries)?
    };

    let Some(index) = selection else {
        println!("cancelled");
        return Ok(());
    };

    let summary = &summaries[index];
    let target = format_target_label(&summary.name, summary.pid, Some(&format!("port {}", port)));
    let prompt = format!("Kill {target}? [y/N]: ");
    if !confirm(&prompt)? {
        println!("cancelled");
        return Ok(());
    }

    attempt_kill(summary.pid, force, &target)
}

fn handle_fuzzy(query: String, force: bool) -> Result<()> {
    let query = query.trim().to_string();
    if query.is_empty() {
        return Err(anyhow!("--fuzzy requires a non-empty query"));
    }

    let mut system = System::new_all();
    system.refresh_processes();
    system.refresh_users_list();
    let users = system.users();

    let port_map = collect_listening_ports_by_pid()?;
    let candidates = build_candidates(&system, users, &query, &port_map);
    if candidates.is_empty() {
        println!("no matches");
        return Ok(());
    }

    let selection = run_fuzzy_tui(&query, &candidates)?;
    let Some(candidate) = selection else {
        println!("cancelled");
        return Ok(());
    };

    let port_label = format_ports_label(&candidate.ports);
    let target = format_target_label(&candidate.name, candidate.pid, port_label.as_deref());
    attempt_kill(candidate.pid, force, &target)
}

fn find_listening_pids_by_port(port: u16) -> Result<Vec<u32>> {
    let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto_flags = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let sockets = get_sockets_info(af_flags, proto_flags).context("failed to query sockets")?;

    let mut pids = BTreeSet::new();
    for socket in sockets {
        match socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                if tcp.local_port == port && tcp.state == TcpState::Listen {
                    for pid in socket.associated_pids {
                        pids.insert(pid);
                    }
                }
            }
            ProtocolSocketInfo::Udp(udp) => {
                if udp.local_port == port {
                    for pid in socket.associated_pids {
                        pids.insert(pid);
                    }
                }
            }
        }
    }

    Ok(pids.into_iter().collect())
}

fn process_summary(system: &System, pid: u32) -> ProcessSummary {
    let name;
    let cmdline;
    if let Some(process) = system.process(Pid::from_u32(pid)) {
        name = process.name().to_string();
        cmdline = join_cmdline(process.cmd());
    } else {
        name = "<unknown>".to_string();
        cmdline = String::new();
    }

    ProcessSummary { pid, name, cmdline }
}

fn select_process_from_port_list(processes: &[ProcessSummary]) -> io::Result<Option<usize>> {
    println!("Multiple listeners found:");
    for (idx, process) in processes.iter().enumerate() {
        let cmd = if process.cmdline.is_empty() {
            "".to_string()
        } else {
            format!(" - {}", process.cmdline)
        };
        println!(
            "[{}] {} (PID {}){}",
            idx + 1,
            process.name,
            process.pid,
            cmd
        );
    }
    print!("Select [1-{}] or press Enter to cancel: ", processes.len());
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let selection: usize = trimmed
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid selection"))?;
    if selection == 0 || selection > processes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "selection out of range",
        ));
    }

    Ok(Some(selection - 1))
}

fn build_candidates(
    system: &System,
    users: &[User],
    query: &str,
    port_map: &HashMap<u32, Vec<u16>>,
) -> Vec<Candidate> {
    let matcher = SkimMatcherV2::default().ignore_case();
    let mut candidates = Vec::new();
    let self_pid = sysinfo::get_current_pid()
        .ok()
        .map(|pid| pid.as_u32());

    for (pid, process) in system.processes() {
        if Some(pid.as_u32()) == self_pid {
            continue;
        }
        let name = process.name().to_string();
        let cmdline = join_cmdline(process.cmd());
        let exe = process.exe().display().to_string();

        let mut search_text = String::new();
        search_text.push_str(&name);
        if !cmdline.is_empty() {
            search_text.push(' ');
            search_text.push_str(&cmdline);
        }
        if !exe.is_empty() {
            search_text.push(' ');
            search_text.push_str(&exe);
        }

        let Some(score) = matcher.fuzzy_match(&search_text, query) else {
            continue;
        };

        let user = process
            .user_id()
            .and_then(|id| lookup_user_name(users, id))
            .unwrap_or_else(|| "-".to_string());

        let display_cmdline = if cmdline.is_empty() {
            name.clone()
        } else {
            cmdline
        };

        let ports = port_map
            .get(&pid.as_u32())
            .map(|ports| format_ports(ports))
            .unwrap_or_else(|| "-".to_string());

        candidates.push(Candidate {
            pid: pid.as_u32(),
            ports,
            name,
            user,
            cpu: process.cpu_usage(),
            mem_kb: process.memory(),
            cmdline: display_cmdline,
            score,
        });
    }

    candidates.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.pid.cmp(&b.pid)));
    if let Some(max_score) = candidates.first().map(|candidate| candidate.score) {
        if max_score > 0 {
            for candidate in &mut candidates {
                let normalized =
                    ((candidate.score as f64 / max_score as f64) * 100.0).floor() as i64;
                candidate.score = normalized;
            }
        }
    }

    candidates.truncate(MAX_RESULTS);
    candidates
}

fn run_fuzzy_tui(query: &str, candidates: &[Candidate]) -> io::Result<Option<Candidate>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = tui_loop(&mut terminal, query, candidates);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

enum UiMode {
    Table,
    Confirm { selected: usize },
}

fn tui_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    query: &str,
    candidates: &[Candidate],
) -> io::Result<Option<Candidate>> {
    let mut state = TableState::default();
    state.select(Some(0));
    let mut mode = UiMode::Table;

    loop {
        terminal.draw(|frame| {
            let size = frame.size();
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .margin(1)
                .constraints([Constraint::Min(5), Constraint::Length(2)])
                .split(size);

            let mut rows: Vec<Row> = candidates
                .iter()
                .map(|candidate| {
                    let cmd = truncate_with_ellipsis(&candidate.cmdline, 60);
                    Row::new(vec![
                        Cell::from(candidate.pid.to_string()),
                        Cell::from(candidate.ports.clone()),
                        Cell::from(candidate.name.clone()),
                        Cell::from(candidate.user.clone()),
                        Cell::from(format!("{:.1}", candidate.cpu)),
                        Cell::from(format!("{}", candidate.mem_kb / 1024)),
                        Cell::from(cmd),
                        Cell::from(candidate.score.to_string()),
                    ])
                })
                .collect();

            rows.push(Row::new(vec![
                Cell::from(""),
                Cell::from(""),
                Cell::from("Cancel"),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ]));

            let header = Row::new(vec![
                Cell::from("PID"),
                Cell::from("Ports"),
                Cell::from("Name"),
                Cell::from("User"),
                Cell::from("CPU%"),
                Cell::from("MemMB"),
                Cell::from("Cmd"),
                Cell::from("Score"),
            ])
            .style(Style::default().add_modifier(Modifier::BOLD));

            let widths = [
                Constraint::Length(7),
                Constraint::Length(10),
                Constraint::Length(18),
                Constraint::Length(12),
                Constraint::Length(6),
                Constraint::Length(7),
                Constraint::Min(20),
                Constraint::Length(7),
            ];

            let table = Table::new(rows, widths)
                .header(header)
                .block(
                    Block::default()
                        .title(format!("Matches for \"{}\"", query))
                        .borders(Borders::ALL),
                )
                .highlight_style(Style::default().add_modifier(Modifier::REVERSED));

            frame.render_stateful_widget(table, chunks[0], &mut state);

            let help = Paragraph::new("j/k or arrows to move, Enter to confirm, q/Esc to quit")
                .block(Block::default());
            frame.render_widget(help, chunks[1]);

            if let UiMode::Confirm { selected } = &mode {
                if let Some(candidate) = candidates.get(*selected) {
                    let port_label = format_ports_label(&candidate.ports);
                    let target =
                        format_target_label(&candidate.name, candidate.pid, port_label.as_deref());
                    let modal_area = centered_rect(55, 20, size);

                    frame.render_widget(Clear, modal_area);
                    let block = Block::default().title("Confirm").borders(Borders::ALL);
                    let inner = block.inner(modal_area);
                    frame.render_widget(block, modal_area);

                    let layout = Layout::default()
                        .direction(Direction::Vertical)
                        .constraints([
                            Constraint::Length(1),
                            Constraint::Length(1),
                            Constraint::Min(1),
                            Constraint::Length(1),
                        ])
                        .split(inner);

                    let message = Paragraph::new(Line::from(Span::raw(format!("Kill {target}?"))))
                    .alignment(Alignment::Center);
                    frame.render_widget(message, layout[0]);

                    let subtitle = Paragraph::new(Line::from(Span::styled(
                        "Press Esc to cancel",
                        Style::default()
                            .add_modifier(Modifier::DIM)
                            .add_modifier(Modifier::SLOW_BLINK),
                    )))
                    .alignment(Alignment::Center);
                    frame.render_widget(subtitle, layout[1]);

                    let yes = Paragraph::new(Line::from(Span::styled(
                        " Yes ",
                        Style::default().add_modifier(Modifier::REVERSED),
                    )))
                    .alignment(Alignment::Center);
                    frame.render_widget(yes, layout[3]);
                }
            }
        })?;

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                let total = candidates.len() + 1;
                let selected = state.selected().unwrap_or(0);
                let mut next_mode: Option<UiMode> = None;
                let mut result: Option<Option<Candidate>> = None;

                match &mut mode {
                    UiMode::Table => match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => result = Some(None),
                        KeyCode::Down | KeyCode::Char('j') => {
                            let next = if selected + 1 >= total {
                                selected
                            } else {
                                selected + 1
                            };
                            state.select(Some(next));
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            let next = if selected == 0 { 0 } else { selected - 1 };
                            state.select(Some(next));
                        }
                        KeyCode::Enter => {
                            if selected >= candidates.len() {
                                result = Some(None);
                            } else {
                                next_mode = Some(UiMode::Confirm { selected });
                            }
                        }
                        _ => {}
                    },
                    UiMode::Confirm { selected } => match key.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') => {
                            result = Some(Some(candidates[*selected].clone()))
                        }
                        KeyCode::Char('n')
                        | KeyCode::Char('N')
                        | KeyCode::Esc
                        | KeyCode::Char('q') => {
                            next_mode = Some(UiMode::Table);
                        }
                        KeyCode::Enter => {
                            result = Some(Some(candidates[*selected].clone()))
                        }
                        _ => {}
                    },
                }

                if let Some(next_mode) = next_mode {
                    mode = next_mode;
                }
                if let Some(result) = result {
                    return Ok(result);
                }
            }
        }
    }
}

fn confirm(prompt: &str) -> io::Result<bool> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let value = input.trim().to_lowercase();
    Ok(value == "y" || value == "yes")
}

fn kill_pid(pid: u32, force: bool) -> Result<()> {
    let signal = if force {
        Signal::SIGKILL
    } else {
        Signal::SIGTERM
    };
    kill(NixPid::from_raw(pid as i32), signal)
        .with_context(|| format!("failed to send signal to PID {pid}"))?;
    Ok(())
}

fn attempt_kill(pid: u32, force: bool, target: &str) -> Result<()> {
    match kill_pid(pid, force) {
        Ok(()) => {
            println!("Killed {}", target);
            Ok(())
        }
        Err(err) => {
            if force {
                return Err(err);
            }
            eprintln!("Failed to terminate {}: {}", target, err);
            let prompt = format!("Failed to terminate {target}. Kill it (SIGKILL)? [y/N]: ");
            if confirm(&prompt)? {
                kill_pid(pid, true)?;
                println!("Killed {} (SIGKILL)", target);
            } else {
                println!("cancelled");
            }
            Ok(())
        }
    }
}

fn join_cmdline(cmd: &[String]) -> String {
    if cmd.is_empty() {
        String::new()
    } else {
        cmd.join(" ")
    }
}

fn truncate_with_ellipsis(input: &str, max_len: usize) -> String {
    if input.len() <= max_len {
        return input.to_string();
    }
    if max_len <= 3 {
        return input.chars().take(max_len).collect();
    }
    let mut truncated: String = input.chars().take(max_len - 3).collect();
    truncated.push_str("...");
    truncated
}

fn lookup_user_name(users: &[User], uid: &Uid) -> Option<String> {
    users
        .iter()
        .find(|user| user.id() == uid)
        .map(|user| user.name().to_string())
}

fn format_target_label(name: &str, pid: u32, port_label: Option<&str>) -> String {
    let mut target = format!("[{name}] (PID {pid}");
    if let Some(port_label) = port_label {
        target.push_str(", ");
        target.push_str(port_label);
    }
    target.push(')');
    target
}

fn format_ports_label(ports: &str) -> Option<String> {
    let trimmed = ports.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    if trimmed.contains(',') {
        Some(format!("ports {}", trimmed))
    } else {
        Some(format!("port {}", trimmed))
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, rect: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(rect);

    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1]);

    horizontal[1]
}

fn collect_listening_ports_by_pid() -> Result<HashMap<u32, Vec<u16>>> {
    let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto_flags = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let sockets = get_sockets_info(af_flags, proto_flags).context("failed to query sockets")?;

    let mut ports_by_pid: HashMap<u32, BTreeSet<u16>> = HashMap::new();
    for socket in sockets {
        match socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                if tcp.state != TcpState::Listen {
                    continue;
                }
                for pid in socket.associated_pids {
                    ports_by_pid
                        .entry(pid)
                        .or_default()
                        .insert(tcp.local_port);
                }
            }
            ProtocolSocketInfo::Udp(udp) => {
                for pid in socket.associated_pids {
                    ports_by_pid
                        .entry(pid)
                        .or_default()
                        .insert(udp.local_port);
                }
            }
        }
    }

    let mut flattened = HashMap::new();
    for (pid, ports) in ports_by_pid {
        let mut list: Vec<u16> = ports.into_iter().collect();
        list.sort_unstable();
        flattened.insert(pid, list);
    }

    Ok(flattened)
}

fn format_ports(ports: &[u16]) -> String {
    if ports.is_empty() {
        return "-".to_string();
    }
    ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(",")
}
