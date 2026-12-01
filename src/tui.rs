use std::{
    io::{self, IsTerminal},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use anyhow::{ensure, Context, Result};
use clap::ValueEnum;
use ratatui::{
    crossterm::{
        event::{
            self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent,
            KeyEventKind, KeyModifiers,
        },
        execute,
    },
    layout::{Constraint, Layout, Position, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Paragraph, Wrap},
    DefaultTerminal, Frame,
};

use crate::{
    remote::{self, Session, SshOptions},
    utils::{Args, CipherSuite, HashPattern},
};

const TIME_RANGE_WARNING: &str = "不限定时间范围可能导致密钥时间戳生成时间严重偏早";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Local,
    Remote,
    Connect,
    Start,
    ListDevices,
}

enum Decision<T> {
    Submit(T),
    Back,
    Cancel,
}

pub fn run() -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "tui requires an interactive terminal"
    );
    let mut modes = Form::new(
        "选择计算模式",
        vec![
            Row::button("Local · 本机 OpenCL", Action::Local),
            Row::button("Remote · 通过 OpenSSH 连接", Action::Remote),
        ],
    );
    let mut local_form: Option<Form> = None;
    let mut connection = Form::new(
        "远端连接",
        vec![
            Row::text(
                "ssh",
                "用户名@主机 / SSH 别名",
                "",
                "输入用户名@主机地址或 SSH 别名。留空连接 vanity-gpu。",
            ),
            Row::text("port", "SSH 端口", "", "留空时使用 OpenSSH 配置。"),
            Row::text(
                "identity",
                "SSH 身份文件",
                "",
                "填写本机私钥文件路径，留空时由 OpenSSH 选择身份。",
            ),
            Row::button("连接并读取远端设备", Action::Connect),
        ],
    );
    let mut remote_form: Option<Form> = None;

    loop {
        match modes.interact(|action, _| Ok(action))? {
            Decision::Submit(Action::Local) => {
                let devices = match local_devices() {
                    Ok(devices) => devices,
                    Err(error) => {
                        modes.error = Some(error.to_string());
                        continue;
                    }
                };
                let form = local_form.get_or_insert_with(|| search_form(false));
                form.set_devices(&devices);
                match choose_search(form, false, &devices)? {
                    Decision::Submit(Some((args, _))) => return crate::run_local(args),
                    Decision::Submit(None) => return print_devices(&devices),
                    Decision::Back => {}
                    Decision::Cancel => return Ok(()),
                }
            }
            Decision::Submit(Action::Remote) => loop {
                let options = match connection.interact(|_, form| form.ssh_options())? {
                    Decision::Submit(options) => options,
                    Decision::Back => break,
                    Decision::Cancel => return Ok(()),
                };
                println!("正在连接。请在当前终端完成 OpenSSH 登录。");
                let session = match Session::connect(&options, true) {
                    Ok(session) => session,
                    Err(error) => {
                        if Session::was_interrupted() {
                            return Ok(());
                        }
                        connection.ssh_diagnostic = Some(SshDiagnostic::new(&format!("{error:#}")));
                        continue;
                    }
                };
                let form = remote_form.get_or_insert_with(|| search_form(true));
                form.set_devices(session.devices());
                match choose_search(form, true, session.devices())? {
                    Decision::Submit(Some((args, shutdown_remote))) => {
                        return remote::run_search(args, session, shutdown_remote);
                    }
                    Decision::Submit(None) => {
                        let result = print_devices(session.devices());
                        drop(session);
                        return result;
                    }
                    Decision::Back => {}
                    Decision::Cancel => return Ok(()),
                }
            },
            Decision::Back | Decision::Cancel => return Ok(()),
            Decision::Submit(_) => unreachable!("mode form only contains mode actions"),
        }
    }
}

fn local_devices() -> Result<Vec<String>> {
    #[cfg(feature = "opencl")]
    {
        let devices = crate::utils::DeviceList::new()?;
        Ok(devices.iter().map(|device| format!("{device:?}")).collect())
    }
    #[cfg(not(feature = "opencl"))]
    anyhow::bail!("当前构建仅支持远端计算，请选择 Remote。")
}

fn print_devices(devices: &[String]) -> Result<()> {
    use io::Write;
    let mut terminal = io::stdout().lock();
    if devices.is_empty() {
        writeln!(terminal, "未发现 OpenCL 设备。")?;
    }
    for (index, name) in devices.iter().enumerate() {
        writeln!(terminal, "Device #{index} - {}", display_text(name))?;
    }
    Ok(())
}

fn choose_search(
    form: &mut Form,
    remote: bool,
    devices: &[String],
) -> Result<Decision<Option<(Args, bool)>>> {
    form.interact(|action, form| {
        if action == Action::ListDevices {
            return Ok(None);
        }
        ensure!(!devices.is_empty(), "未发现 OpenCL 设备。");
        let mut args = form.search_args(remote)?;
        let shutdown_remote = remote && form.selected("shutdown") != 0;
        if remote {
            ensure!(
                !shutdown_remote || args.target_hits().is_some(),
                "自动关机需要填写目标结果数。"
            );
            remote::validate_args(&mut args, shutdown_remote)?;
        }
        Ok(Some((args, shutdown_remote)))
    })
}

fn search_form(remote: bool) -> Form {
    let defaults = Args::default();
    let suites: Vec<_> = CipherSuite::value_variants()
        .iter()
        .map(|suite| suite.to_possible_value().unwrap().get_name().to_owned())
        .collect();
    let default_suite = defaults.cipher_suite.to_possible_value().unwrap();
    let selected_suite = suites
        .iter()
        .position(|suite| suite == default_suite.get_name())
        .unwrap();

    let mut form = Form::new(
        if remote {
            "Remote · 远端算号"
        } else {
            "Local · 本机算号"
        },
        vec![
            Row::choice(
                "cipher",
                "密钥类型",
                suites,
                selected_suite,
                "Ed25519、ECDSA 和 RSA 搜索主钥，Cv25519 和 ECDH 搜索子钥。",
            ),
            Row::text(
                "user",
                "用户 ID",
                &defaults.user_id,
                "例如 Name <name@example.com>。",
            ),
            Row::text(
                "pattern",
                "指纹模式",
                "",
                "十六进制字符固定，G 至 Z 表示可重复的通配符。例 11XXYYZZ。",
            ),
            if remote {
                Row::disabled(
                    "filter",
                    "OpenCL 过滤表达式",
                    "仅本机模式",
                    "远端接受结构化指纹模式。",
                )
            } else {
                Row::text(
                    "filter",
                    "OpenCL 过滤表达式",
                    "",
                    "高级选项。例 (h[4] & 0xFFFF) == 0x1234。",
                )
            },
            Row::text(
                "output",
                "本机输出目录",
                "",
                if remote {
                    "远端算号需要本机输出目录。"
                } else {
                    "留空时不保存私钥文件。"
                },
            ),
            Row::choice(
                "device",
                "OpenCL 设备",
                vec!["自动".into()],
                0,
                "使用方向键选择设备编号。",
            ),
            Row::text("thread", "线程数", "", "留空时由设备决定。"),
            Row::text(
                "iteration",
                "迭代次数",
                &defaults.iteration.to_string(),
                "每个工作项最多执行的哈希次数。",
            ),
            Row::text("timeout", "超时（秒）", "", "留空时持续运行。"),
            Row::text(
                "count",
                "目标结果数",
                "",
                "保存或输出指定数量的匹配密钥后退出。留空持续搜索。",
            ),
            Row::toggle("quiet", "隐藏进度", defaults.no_progress),
            if remote {
                Row::disabled(
                    "hide_secret",
                    "隐藏 GPG 私钥日志",
                    "开启",
                    "私钥只写入本机指定目录。",
                )
            } else {
                Row::toggle(
                    "hide_secret",
                    "隐藏 GPG 私钥日志",
                    defaults.no_secret_key_logging,
                )
            },
            Row::choice(
                "direction",
                "搜索方向",
                vec!["向过去".into(), "向未来".into()],
                usize::from(defaults.future_timestamp),
                "从起始时间戳开始逐秒搜索。",
            ),
            Row::text("start_time", "起始 Unix 时间戳", "", "留空时使用当前时间。"),
            Row::text(
                "range",
                "最大时间范围（秒）",
                "",
                if remote {
                    "留空时每把候选密钥最多搜索 2^29 个时间戳，填 0 只检查起点。"
                } else {
                    "留空时由线程数和迭代次数决定每把候选密钥的搜索量。"
                },
            ),
        ],
    );
    if remote {
        form.rows.push(Row::choice(
            "shutdown",
            "达标后远端操作",
            vec!["保留实例".into(), "关闭远端实例".into()],
            0,
            "自动关机会在全部结果保存到本机后关闭当前 SSH 主机。",
        ));
    }
    form.rows.extend([
        Row::button("开始算号", Action::Start),
        Row::button("列出设备并退出", Action::ListDevices),
    ]);
    form
}

struct RestoreTerminal {
    active: bool,
}

impl RestoreTerminal {
    fn restore(&mut self) -> io::Result<()> {
        let paste = execute!(io::stdout(), DisableBracketedPaste);
        let terminal = ratatui::try_restore();
        self.active = paste.is_err() || terminal.is_err();
        paste.and(terminal)
    }
}

impl Drop for RestoreTerminal {
    fn drop(&mut self) {
        if self.active {
            let _ = self.restore();
        }
    }
}

struct Form {
    title: &'static str,
    rows: Vec<Row>,
    focus: usize,
    first_visible: usize,
    error: Option<String>,
    ssh_diagnostic: Option<SshDiagnostic>,
}

impl Form {
    fn new(title: &'static str, rows: Vec<Row>) -> Self {
        Self {
            title,
            rows,
            focus: 0,
            first_visible: 0,
            error: None,
            ssh_diagnostic: None,
        }
    }

    fn ssh_options(&self) -> Result<SshOptions> {
        let ssh = self
            .nonempty("ssh")
            .map_or_else(|| SshOptions::default().ssh, |host| host.trim().to_owned());
        ensure!(
            !ssh.starts_with('-') && !ssh.chars().any(char::is_whitespace),
            "请输入有效的 SSH 主机或别名。"
        );
        let port: Option<u16> = self.number("port", "SSH 端口")?;
        ensure!(port != Some(0), "SSH 端口必须在 1 至 65535 之间。");
        Ok(SshOptions {
            ssh,
            ssh_port: port,
            ssh_identity: self.nonempty("identity").map(PathBuf::from),
        })
    }

    fn search_args(&self, remote: bool) -> Result<Args> {
        let cipher_suite =
            CipherSuite::from_str(self.value("cipher"), false).map_err(anyhow::Error::msg)?;
        let pattern = self.nonempty("pattern");
        let filter = if remote {
            None
        } else {
            self.nonempty("filter")
        };
        ensure!(
            pattern.is_some() || filter.is_some(),
            "填写指纹模式，或在本机模式下填写过滤表达式。"
        );
        if let Some(pattern) = &pattern {
            HashPattern::from_str(pattern).context("指纹模式无效")?;
        }
        let thread = self.number("thread", "线程数")?;
        let iteration = self
            .number("iteration", "迭代次数")?
            .unwrap_or_else(|| Args::default().iteration);
        ensure!(
            thread != Some(0) && iteration != 0,
            "线程数及迭代次数必须大于 0。"
        );
        let timeout: Option<f64> = self.number("timeout", "超时")?;
        ensure!(
            timeout.is_none_or(|seconds| seconds.is_finite() && seconds >= 0.0),
            "超时必须是有限的非负秒数。"
        );
        let start_timestamp: Option<i64> = self.number("start_time", "起始时间戳")?;
        ensure!(
            start_timestamp.is_none_or(|timestamp| u32::try_from(timestamp).is_ok()),
            "起始时间戳必须在 0 至 4294967295 之间。"
        );
        let count = self.number("count", "目标结果数")?;
        ensure!(count != Some(0), "目标结果数必须大于 0。");
        Ok(Args {
            cipher_suite,
            user_id: self.value("user").to_owned(),
            pattern,
            filter,
            output: self.nonempty("output"),
            device: self.selected("device").checked_sub(1),
            thread,
            iteration,
            timeout,
            oneshot: false,
            count,
            no_progress: self.selected("quiet") != 0,
            no_secret_key_logging: remote || self.selected("hide_secret") != 0,
            list_device: false,
            future_timestamp: self.selected("direction") != 0,
            start_timestamp,
            max_time_range: self.number("range", "最大时间范围")?,
        })
    }

    fn row(&self, id: &str) -> &Row {
        self.rows.iter().find(|row| row.id == id).unwrap()
    }

    fn value(&self, id: &str) -> &str {
        self.row(id).value()
    }

    fn selected(&self, id: &str) -> usize {
        match self.row(id).control {
            Control::Choice { selected, .. } => selected,
            _ => unreachable!("expected choice field"),
        }
    }

    fn nonempty(&self, id: &str) -> Option<String> {
        let value = self.value(id);
        (!value.trim().is_empty()).then(|| value.to_owned())
    }

    fn number<T: FromStr>(&self, id: &str, label: &str) -> Result<Option<T>> {
        self.nonempty(id)
            .map(|value| {
                value
                    .trim()
                    .parse()
                    .map_err(|_| anyhow::anyhow!("{label}格式错误。"))
            })
            .transpose()
    }

    fn set_devices(&mut self, devices: &[String]) {
        let row = self.rows.iter_mut().find(|row| row.id == "device").unwrap();
        if let Control::Choice { values, selected } = &mut row.control {
            values.truncate(1);
            values.extend(
                devices
                    .iter()
                    .enumerate()
                    .map(|(index, name)| format!("#{index} {}", display_text(name))),
            );
            if *selected >= values.len() {
                *selected = 0;
            }
        }
    }

    fn interact<T>(&mut self, submit: impl Fn(Action, &Self) -> Result<T>) -> Result<Decision<T>> {
        let mut restore = RestoreTerminal { active: true };
        let mut terminal = ratatui::try_init().context("无法初始化终端")?;
        execute!(io::stdout(), EnableBracketedPaste)?;
        let result = self.read_events(&mut terminal, submit);
        restore.restore().context("无法恢复终端")?;
        result
    }

    fn read_events<T>(
        &mut self,
        terminal: &mut DefaultTerminal,
        submit: impl Fn(Action, &Self) -> Result<T>,
    ) -> Result<Decision<T>> {
        loop {
            terminal.draw(|frame| {
                if let Some(diagnostic) = self.open_diagnostic() {
                    diagnostic.draw(frame);
                } else {
                    self.draw(frame);
                }
            })?;
            while !event::poll(Duration::from_millis(100))? {
                if Session::was_interrupted() {
                    return Ok(Decision::Cancel);
                }
            }
            let input = event::read()?;
            if let Event::Key(key) = input {
                if key.kind == KeyEventKind::Release {
                    continue;
                }
                if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                    return Ok(Decision::Cancel);
                }
                if let Some(diagnostic) = self.open_diagnostic() {
                    diagnostic.handle_key(key.code);
                    continue;
                }
            }
            if self.open_diagnostic().is_some() {
                continue;
            }
            match input {
                Event::Paste(text) => {
                    self.error = None;
                    self.insert(&text);
                }
                Event::Key(key) => match key.code {
                    KeyCode::F(2) => {
                        if let Some(diagnostic) = &mut self.ssh_diagnostic {
                            diagnostic.open = true;
                        }
                    }
                    KeyCode::Esc => return Ok(Decision::Back),
                    KeyCode::Enter => match self.rows[self.focus].control {
                        Control::Button(action) => match submit(action, self) {
                            Ok(value) => {
                                self.error = None;
                                self.ssh_diagnostic = None;
                                return Ok(Decision::Submit(value));
                            }
                            Err(error) => self.error = Some(display_text(&format!("{error:#}"))),
                        },
                        _ => self.focus_next(true),
                    },
                    _ => self.edit(key),
                },
                _ => {}
            }
        }
    }

    fn open_diagnostic(&mut self) -> Option<&mut SshDiagnostic> {
        self.ssh_diagnostic
            .as_mut()
            .filter(|diagnostic| diagnostic.open)
    }

    fn edit(&mut self, key: KeyEvent) {
        self.error = None;
        match key.code {
            KeyCode::BackTab | KeyCode::Up => self.focus_next(false),
            KeyCode::Tab if key.modifiers.contains(KeyModifiers::SHIFT) => self.focus_next(false),
            KeyCode::Tab | KeyCode::Down => self.focus_next(true),
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Control::Text { value, cursor } = &mut self.rows[self.focus].control {
                    value.clear();
                    *cursor = 0;
                }
            }
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                if c == ' ' {
                    if let Control::Choice { .. } = self.rows[self.focus].control {
                        self.rows[self.focus].edit(KeyCode::Right);
                        return;
                    }
                }
                let mut encoding = [0; 4];
                self.insert(c.encode_utf8(&mut encoding));
            }
            _ => self.rows[self.focus].edit(key.code),
        }
    }

    fn insert(&mut self, value: &str) {
        if let Control::Text {
            value: field,
            cursor,
        } = &mut self.rows[self.focus].control
        {
            let value = display_text(value);
            field.insert_str(*cursor, &value);
            *cursor += value.len();
        }
    }

    fn focus_next(&mut self, forward: bool) {
        let len = self.rows.len();
        let step = if forward { 1 } else { len - 1 };
        loop {
            self.focus = (self.focus + step) % len;
            if !matches!(self.rows[self.focus].control, Control::Disabled(_)) {
                break;
            }
        }
    }

    fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        if area.width < 50 || area.height < 10 {
            frame.render_widget(
                Paragraph::new("请把终端调整至至少 50 列、10 行。\nEsc 返回，Ctrl+C 取消。")
                    .wrap(Wrap { trim: true }),
                area,
            );
            return;
        }
        let mut shortcuts = vec![
            Line::raw("↑/↓ 或 Tab 切换 · ←/→ 选项 · Enter 确认"),
            Line::raw("Esc 返回 · Ctrl+U 清空 · Ctrl+C 取消"),
        ];
        if self.ssh_diagnostic.is_some() {
            shortcuts.push(Line::styled(
                "F2 查看上次 SSH 错误详情",
                Style::default().fg(Color::LightYellow),
            ));
        }
        let [fields, info, keys] = Layout::vertical([
            Constraint::Fill(1),
            Constraint::Length(2),
            Constraint::Length(shortcuts.len() as u16),
        ])
        .areas(area);
        let panel = Block::bordered().title(self.title);
        let inner = panel.inner(fields);
        frame.render_widget(panel, fields);
        self.first_visible = self.first_visible.min(self.focus);
        while self.first_visible < self.focus
            && self.rows[self.first_visible..=self.focus]
                .iter()
                .map(|row| row.height(inner.width))
                .sum::<u16>()
                > inner.height
        {
            self.first_visible += 1;
        }
        let mut offset = 0;
        for (index, row) in self.rows.iter().enumerate().skip(self.first_visible) {
            if offset >= inner.height {
                break;
            }
            let height = row.height(inner.width).min(inner.height - offset);
            row.draw(
                frame,
                Rect {
                    y: inner.y + offset,
                    height,
                    ..inner
                },
                index == self.focus,
            );
            offset += height;
        }

        let (message, color) = match &self.error {
            Some(error) => (error.as_str(), Color::LightRed),
            None => (self.rows[self.focus].hint, Color::Gray),
        };
        frame.render_widget(
            Paragraph::new(message)
                .style(Style::default().fg(color))
                .wrap(Wrap { trim: true }),
            info,
        );
        frame.render_widget(Paragraph::new(shortcuts).wrap(Wrap { trim: true }), keys);
    }
}

struct SshDiagnostic {
    message: String,
    open: bool,
    offset: usize,
    max_offset: usize,
    page_size: usize,
}

impl SshDiagnostic {
    fn new(message: &str) -> Self {
        let message = message
            .chars()
            .filter(|&ch| ch == '\n' || ch == '\t' || !ch.is_control())
            .collect::<String>()
            .replace('\t', "    ");
        Self {
            message,
            open: true,
            offset: 0,
            max_offset: 0,
            page_size: 1,
        }
    }

    fn handle_key(&mut self, key: KeyCode) {
        self.offset = match key {
            KeyCode::Esc | KeyCode::Enter => {
                self.open = false;
                return;
            }
            KeyCode::Up => self.offset.saturating_sub(1),
            KeyCode::Down => self.offset.saturating_add(1).min(self.max_offset),
            KeyCode::PageUp => self.offset.saturating_sub(self.page_size),
            KeyCode::PageDown => self
                .offset
                .saturating_add(self.page_size)
                .min(self.max_offset),
            KeyCode::Home => 0,
            KeyCode::End => self.max_offset,
            _ => self.offset,
        };
    }

    fn draw(&mut self, frame: &mut Frame) {
        let [panel, footer] =
            Layout::vertical([Constraint::Fill(1), Constraint::Length(2)]).areas(frame.area());
        let border = Block::bordered().title("SSH 连接失败");
        let inner = border.inner(panel);
        frame.render_widget(border, panel);

        let lines = wrap_diagnostic(&self.message, usize::from(inner.width.max(1)));
        self.page_size = usize::from(inner.height.max(1));
        self.max_offset = lines.len().saturating_sub(self.page_size);
        self.offset = self.offset.min(self.max_offset);
        let end = (self.offset + self.page_size).min(lines.len());
        let position = format!("第 {}–{} 行 / 共 {} 行", self.offset + 1, end, lines.len());
        frame.render_widget(
            Paragraph::new(
                lines[self.offset..end]
                    .iter()
                    .map(|line| Line::raw(*line))
                    .collect::<Vec<_>>(),
            ),
            inner,
        );
        frame.render_widget(
            Paragraph::new(vec![
                Line::raw(position),
                Line::raw("↑/↓ 滚动 · PgUp/PgDn 翻页 · Esc 返回连接表单"),
            ])
            .wrap(Wrap { trim: true }),
            footer,
        );
    }
}

// Wrap at terminal cell boundaries so page offsets include wrapped SSH output lines.
fn wrap_diagnostic(message: &str, width: usize) -> Vec<&str> {
    let mut rows = Vec::new();
    for line in message.split('\n') {
        let mut start = 0;
        let mut column = 0;
        let mut utf8 = [0; 4];
        for (index, ch) in line.char_indices() {
            let encoded: &str = ch.encode_utf8(&mut utf8);
            let cells = Span::raw(encoded).width();
            if index > start && column + cells > width {
                rows.push(&line[start..index]);
                start = index;
                column = 0;
            }
            column += cells;
        }
        rows.push(&line[start..]);
    }
    rows
}

struct Row {
    id: &'static str,
    label: &'static str,
    hint: &'static str,
    control: Control,
}

enum Control {
    Text {
        value: String,
        cursor: usize,
    },
    Choice {
        values: Vec<String>,
        selected: usize,
    },
    Disabled(&'static str),
    Button(Action),
}

impl Row {
    fn text(id: &'static str, label: &'static str, value: &str, hint: &'static str) -> Self {
        Self {
            id,
            label,
            hint,
            control: Control::Text {
                value: value.to_owned(),
                cursor: value.len(),
            },
        }
    }

    fn choice(
        id: &'static str,
        label: &'static str,
        values: Vec<String>,
        selected: usize,
        hint: &'static str,
    ) -> Self {
        Self {
            id,
            label,
            hint,
            control: Control::Choice { values, selected },
        }
    }

    fn toggle(id: &'static str, label: &'static str, on: bool) -> Self {
        Self::choice(
            id,
            label,
            vec!["关闭".into(), "开启".into()],
            usize::from(on),
            "用方向键或空格切换。",
        )
    }

    fn disabled(
        id: &'static str,
        label: &'static str,
        value: &'static str,
        hint: &'static str,
    ) -> Self {
        Self {
            id,
            label,
            hint,
            control: Control::Disabled(value),
        }
    }

    fn button(label: &'static str, action: Action) -> Self {
        Self {
            id: "",
            label,
            hint: "按 Enter 确认。",
            control: Control::Button(action),
        }
    }

    fn value(&self) -> &str {
        match &self.control {
            Control::Text { value, .. } => value,
            Control::Choice { values, selected } => &values[*selected],
            Control::Disabled(value) => value,
            Control::Button(_) => "",
        }
    }

    fn edit(&mut self, key: KeyCode) {
        match &mut self.control {
            Control::Text { value, cursor } => {
                let previous = value[..*cursor]
                    .char_indices()
                    .next_back()
                    .map_or(0, |(index, _)| index);
                let next = *cursor + value[*cursor..].chars().next().map_or(0, char::len_utf8);
                match key {
                    KeyCode::Left => *cursor = previous,
                    KeyCode::Right => *cursor = next,
                    KeyCode::Home => *cursor = 0,
                    KeyCode::End => *cursor = value.len(),
                    KeyCode::Backspace => {
                        value.drain(previous..*cursor);
                        *cursor = previous;
                    }
                    KeyCode::Delete => {
                        value.drain(*cursor..next);
                    }
                    _ => {}
                }
            }
            Control::Choice { values, selected } => match key {
                KeyCode::Left => *selected = (*selected + values.len() - 1) % values.len(),
                KeyCode::Right => *selected = (*selected + 1) % values.len(),
                _ => {}
            },
            _ => {}
        }
    }

    fn height(&self, width: u16) -> u16 {
        if self.id == "range" {
            let warning_width = Span::raw(TIME_RANGE_WARNING).width();
            return 1 + warning_width.div_ceil(usize::from(width.max(1))) as u16;
        }
        1
    }

    fn draw(&self, frame: &mut Frame, area: Rect, focused: bool) {
        let line = Rect { height: 1, ..area };
        let style = if focused {
            Style::default()
                .fg(Color::Black)
                .bg(Color::LightCyan)
                .add_modifier(Modifier::BOLD)
        } else if matches!(self.control, Control::Disabled(_)) {
            Style::default().fg(Color::DarkGray)
        } else {
            Style::default()
        };
        if matches!(self.control, Control::Button(_)) {
            frame.render_widget(
                Paragraph::new(format!("  {}", self.label)).style(style),
                line,
            );
            return;
        }

        let [label, value] = Layout::horizontal([
            Constraint::Length((line.width / 2).min(27)),
            Constraint::Fill(1),
        ])
        .areas(line);
        frame.render_widget(
            Paragraph::new(format!("  {}", self.label)).style(style),
            label,
        );
        let text = self.value();
        let mut visible_start = 0;
        if let Control::Text { cursor, .. } = self.control {
            if focused && value.width > 0 {
                let mut width = Span::raw(&text[..cursor]).width();
                while visible_start < cursor && width >= usize::from(value.width) {
                    let first = text[visible_start..].chars().next().unwrap();
                    let end = visible_start + first.len_utf8();
                    width = width.saturating_sub(Span::raw(&text[visible_start..end]).width());
                    visible_start = end;
                }
                frame.set_cursor_position(Position::new(value.x + width as u16, value.y));
            }
        }
        frame.render_widget(Paragraph::new(&text[visible_start..]).style(style), value);

        if self.id == "range" && area.height > 1 {
            frame.render_widget(
                Paragraph::new(TIME_RANGE_WARNING)
                    .style(Style::default().fg(Color::LightYellow))
                    .wrap(Wrap { trim: false }),
                Rect {
                    y: area.y + 1,
                    height: area.height - 1,
                    ..area
                },
            );
        }
    }
}

fn display_text(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_control()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_diagnostic_preserves_lines_and_scrolls_to_the_end() {
        assert_eq!(
            wrap_diagnostic("主机: refused\nexit 255", 6),
            ["主机: ", "refuse", "d", "exit 2", "55"]
        );
        let detail = format!(
            "ssh exited with code 255\r\n{}final error line",
            "stderr detail\n".repeat(20)
        );
        let mut diagnostic = SshDiagnostic::new(&detail);
        let backend = ratatui::backend::TestBackend::new(60, 10);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();

        terminal.draw(|frame| diagnostic.draw(frame)).unwrap();
        assert!(rendered_text(&terminal).contains("ssh exited with code 255"));
        assert!(!rendered_text(&terminal).contains("final error line"));

        diagnostic.handle_key(KeyCode::End);
        terminal.draw(|frame| diagnostic.draw(frame)).unwrap();
        assert!(rendered_text(&terminal).contains("final error line"));
        diagnostic.handle_key(KeyCode::Esc);
        assert!(!diagnostic.open);
    }

    fn rendered_text(terminal: &ratatui::Terminal<ratatui::backend::TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn search_form_defaults_and_range_warning() {
        for remote in [false, true] {
            let mut form = search_form(remote);
            form.focus = form
                .rows
                .iter()
                .position(|row| row.id == "pattern")
                .unwrap();
            form.insert("1234");
            let args = form.search_args(remote).unwrap();
            assert_eq!(args.max_time_range, None);
            assert_eq!(args.target_hits(), None);
            if remote {
                assert_eq!(form.selected("shutdown"), 0);
            }
            assert!(!args.future_timestamp);
            assert_eq!(args.iteration, Args::default().iteration);
            assert_eq!(args.no_secret_key_logging, remote);
            assert!(form.row("range").height(80) > 1);
        }
    }

    #[test]
    fn time_range_warning_is_drawn_next_to_the_field() {
        let mut form = search_form(false);
        form.focus = form.rows.iter().position(|row| row.id == "range").unwrap();
        let backend = ratatui::backend::TestBackend::new(80, 24);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|frame| form.draw(frame)).unwrap();
        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .flat_map(|cell| cell.symbol().chars())
            .filter(|ch| !ch.is_whitespace())
            .collect();
        assert!(rendered.contains(TIME_RANGE_WARNING));
    }

    #[test]
    fn text_edit_keeps_unicode_character_boundaries() {
        let mut form = search_form(false);
        form.focus = form.rows.iter().position(|row| row.id == "user").unwrap();
        form.insert("中文");
        form.rows[form.focus].edit(KeyCode::Backspace);
        assert!(form.value("user").ends_with('中'));
    }

    #[test]
    fn local_form_maps_search_options() {
        let mut form = search_form(false);
        form.set_devices(&["test GPU".into()]);
        for (id, text) in [
            ("user", "测试 <test@example.com>"),
            ("pattern", "1234"),
            ("filter", "(h[4] & 0xFFFF) == 0x1234"),
            ("output", "keys with spaces"),
            ("thread", "16"),
            ("iteration", "32"),
            ("timeout", "7.5"),
            ("count", "3"),
            ("start_time", "1640995200"),
            ("range", "500"),
        ] {
            form.focus = form.rows.iter().position(|row| row.id == id).unwrap();
            form.edit(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
            form.insert(text);
        }
        for id in ["cipher", "device", "quiet", "hide_secret", "direction"] {
            form.rows
                .iter_mut()
                .find(|row| row.id == id)
                .unwrap()
                .edit(KeyCode::Right);
        }

        let args = form.search_args(false).unwrap();
        assert!(matches!(args.cipher_suite, CipherSuite::Cv25519));
        assert_eq!(args.user_id, "测试 <test@example.com>");
        assert_eq!(args.pattern.as_deref(), Some("1234"));
        assert_eq!(args.filter.as_deref(), Some("(h[4] & 0xFFFF) == 0x1234"));
        assert_eq!(args.output.as_deref(), Some("keys with spaces"));
        assert_eq!(args.device, Some(0));
        assert_eq!(args.thread, Some(16));
        assert_eq!(args.iteration, 32);
        assert_eq!(args.timeout, Some(7.5));
        assert_eq!(args.target_hits(), Some(3));
        assert!(args.no_progress && args.no_secret_key_logging && args.future_timestamp);
        assert_eq!(args.start_timestamp, Some(1_640_995_200));
        assert_eq!(args.max_time_range, Some(500));
        assert!(!args.list_device);
    }
}
