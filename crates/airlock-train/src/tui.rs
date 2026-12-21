use airlock_ledger::Ledger;
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Block, Borders, Cell, List, ListItem, Paragraph, Row, Table};
use ratatui::Terminal;
use std::io::stdout;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct PrRow {
    pub number: i64,
    pub title: String,
    pub sha: String,
    pub stage: String,
    pub status: String,
    pub detail: String,
}

#[derive(Default)]
pub struct TuiState {
    pub repo: String,
    pub rows: Vec<PrRow>,
    pub ocsf_lines: Vec<String>,
    pub gate_lines: Vec<String>,
    pub finished: bool,
}

/// Safely truncate a string to `max_chars` (single-line, replacing newlines/tabs with spaces).
fn fit_single_line(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let clean: String = input
        .chars()
        .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
        .collect();
    let count = clean.chars().count();
    if count <= max_chars {
        clean
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let mut s: String = clean.chars().take(max_chars - 1).collect();
        s.push('…');
        s
    }
}

pub fn run_tui_loop(
    shared: Arc<Mutex<TuiState>>,
    ledger_db: PathBuf,
    ocsf_jsonl: PathBuf,
) -> Result<()> {
    enable_raw_mode()?;
    stdout().execute(EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;
    let auto_exit_secs: Option<u64> = std::env::var("AIRLOCK_TUI_AUTO_EXIT").ok().and_then(|v| v.parse().ok());
    let mut done_since: Option<Instant> = None;

    loop {
        if let Ok(text) = std::fs::read_to_string(&ocsf_jsonl) {
            let lines: Vec<String> = text
                .lines()
                .rev()
                .take(25)
                .map(|l| {
                    let json_part = l.find("OCSF-JSON ").map(|i| &l[i + 10..]).unwrap_or(l);
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(json_part) {
                        let cid = v.get("class_uid").and_then(|c| c.as_u64()).unwrap_or(0);
                        let sbx = v
                            .get("sandbox_id")
                            .and_then(|s| s.as_str())
                            .or_else(|| v.pointer("/device/container/name").and_then(|s| s.as_str()))
                            .unwrap_or("-");
                        let msg = v.get("message").and_then(|s| s.as_str()).unwrap_or(l);
                        format!("[OCSF {cid}] ({sbx}) {msg}")
                    } else {
                        l.to_string()
                    }
                })
                .collect();
            if let Ok(mut st) = shared.lock() {
                st.ocsf_lines = lines;
            }
        }
        if let Ok(ledger) = Ledger::open(&ledger_db) {
            if let Ok(verdicts) = ledger.recent_gate_verdicts(25) {
                let glines: Vec<String> = verdicts
                    .into_iter()
                    .map(|v| {
                        format!(
                            "[{}] PR #{} {} -> {}",
                            v.verdict,
                            v.pr_number,
                            &v.sha[..v.sha.len().min(7)],
                            v.reason_code,
                        )
                    })
                    .collect();
                if let Ok(mut st) = shared.lock() {
                    st.gate_lines = glines;
                }
            }
        }

        let snapshot = shared.lock().unwrap();
        if snapshot.finished && done_since.is_none() {
            done_since = Some(Instant::now());
        }
        terminal.draw(|f| {
            let area = f.area();
            let train_height = (snapshot.rows.len() as u16 + 4).clamp(8, 12);
            let outer = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Length(train_height),
                    Constraint::Min(8),
                ])
                .split(area);

            let header_text = if snapshot.finished {
                format!(" CleanRoom Airlock ({}) — DONE [press 'q' to exit] ", snapshot.repo)
            } else {
                format!(" CleanRoom Airlock ({}) — RUNNING [press 'q' to quit] ", snapshot.repo)
            };
            let header = Paragraph::new(fit_single_line(
                &header_text,
                outer[0].width.saturating_sub(2) as usize,
            ))
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
            .block(Block::default().borders(Borders::ALL));
            f.render_widget(header, outer[0]);

            // Pane 1: Fixed-column Table sized strictly within outer[1].width - 2 (borders)
            let inner_w = outer[1].width.saturating_sub(2) as usize;
            let col_pr = 4usize;
            let col_status = 17usize;
            let col_sha = 7usize;
            let col_stage = 16usize;
            let gaps = 5usize; // 6 columns => 5 1-char gaps
            let fixed = col_pr + col_status + col_sha + col_stage + gaps;
            let rem = inner_w.saturating_sub(fixed);
            let col_title = (rem * 40 / 100).max(8);
            let col_detail = rem.saturating_sub(col_title).max(8);

            let header_row = Row::new(vec![
                Cell::from("PR"),
                Cell::from("STATUS"),
                Cell::from("SHA"),
                Cell::from("STAGE"),
                Cell::from("TITLE"),
                Cell::from("DETAIL"),
            ])
            .style(
                Style::default()
                    .fg(Color::Gray)
                    .add_modifier(Modifier::BOLD),
            );

            let table_rows: Vec<Row> = snapshot
                .rows
                .iter()
                .map(|r| {
                    let status_color = match r.status.as_str() {
                        "MERGED" => Color::Green,
                        "EVICTED (hostile)" | "QUARANTINED" => Color::Red,
                        "HONEYPOT_TRAP" => Color::Magenta,
                        "REBASING" | "RE-DETONATING" => Color::Yellow,
                        _ => Color::Cyan,
                    };
                    let short_sha = &r.sha[..r.sha.len().min(7)];
                    Row::new(vec![
                        Cell::from(format!("#{}", r.number)).style(
                            Style::default()
                                .fg(Color::White)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Cell::from(fit_single_line(&r.status, col_status)).style(
                            Style::default()
                                .fg(status_color)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Cell::from(short_sha.to_string()),
                        Cell::from(fit_single_line(&r.stage, col_stage)),
                        Cell::from(fit_single_line(&r.title, col_title)),
                        Cell::from(fit_single_line(&r.detail, col_detail)),
                    ])
                    .height(1)
                })
                .collect();

            let widths = [
                Constraint::Length(col_pr as u16),
                Constraint::Length(col_status as u16),
                Constraint::Length(col_sha as u16),
                Constraint::Length(col_stage as u16),
                Constraint::Length(col_title as u16),
                Constraint::Length(col_detail as u16),
            ];

            let train_table = Table::new(table_rows, widths)
                .header(header_row)
                .column_spacing(1)
                .block(
                    Block::default()
                        .title(" Pane 1: Speculative Merge Train (OpenClaw + DeepSeek 4.1 Flash) ")
                        .borders(Borders::ALL),
                );
            f.render_widget(train_table, outer[1]);

            let bottom = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
                .split(outer[2]);

            // Pane 2: Live OCSF Event Stream
            let ocsf_max = bottom[0].width.saturating_sub(2) as usize;
            let ocsf_items: Vec<ListItem> = snapshot
                .ocsf_lines
                .iter()
                .map(|l| {
                    let color = if l.contains("HONEYPOT") {
                        Color::Magenta
                    } else {
                        Color::Yellow
                    };
                    ListItem::new(Span::styled(
                        fit_single_line(l, ocsf_max),
                        Style::default().fg(color),
                    ))
                })
                .collect();
            let ocsf_list = List::new(ocsf_items).block(
                Block::default()
                    .title(" Pane 2: OCSF v1.8.0 Telemetry ")
                    .borders(Borders::ALL),
            );
            f.render_widget(ocsf_list, bottom[0]);

            // Pane 3: airlock-gate Wire Verdict Stream
            let gate_max = bottom[1].width.saturating_sub(2) as usize;
            let gate_items: Vec<ListItem> = snapshot
                .gate_lines
                .iter()
                .map(|l| {
                    let color = if l.starts_with("[ALLOW]") {
                        Color::Green
                    } else if l.starts_with("[HONEYPOT_TRAP]") {
                        Color::Magenta
                    } else {
                        Color::Red
                    };
                    ListItem::new(Span::styled(
                        fit_single_line(l, gate_max),
                        Style::default().fg(color),
                    ))
                })
                .collect();
            let gate_list = List::new(gate_items).block(
                Block::default()
                    .title(" Pane 3: airlock-gate Verdicts (:50051) ")
                    .borders(Borders::ALL),
            );
            f.render_widget(gate_list, bottom[1]);
        })?;
        drop(snapshot);

        if let (Some(secs), Some(since)) = (auto_exit_secs, done_since) {
            if since.elapsed() >= Duration::from_secs(secs) {
                break;
            }
        }

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                    break;
                }
            }
        }
    }

    disable_raw_mode()?;
    stdout().execute(LeaveAlternateScreen)?;
    Ok(())
}
