// Serial console support: list the ports, open one with the usual line settings, and hand it to `ssh::Session`
// (which does the screen, command capture and pager handling for SSH and serial alike).
use crate::ssh::{Console, Err, Session};
use serialport::{DataBits, FlowControl, Parity, SerialPort, SerialPortBuilder, SerialPortType, StopBits};
use std::collections::HashSet;
use std::io::Write;
use std::time::Duration;

/// The line settings. Most network gear defaults to 9600 8N1 with no flow control.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub baud: u32,
    pub data_bits: u8,
    pub parity: String,  // "none", "odd" or "even"
    pub stop_bits: u8,   // 1 or 2
    pub flow: String,    // "none", "hardware" (RTS/CTS) or "software" (XON/XOFF)
}

impl Settings {
    /// "9600 8N1", shown in the session list and tab tooltip.
    pub fn framing(&self) -> String {
        let parity = match self.parity.as_str() { "odd" => 'O', "even" => 'E', _ => 'N' };
        format!("{} {}{}{}", self.baud, self.data_bits, parity, self.stop_bits)
    }

    fn builder(&self, path: &str) -> Result<SerialPortBuilder, Err> {
        let data = match self.data_bits {
            5 => DataBits::Five, 6 => DataBits::Six, 7 => DataBits::Seven, 8 => DataBits::Eight,
            n => return Err(format!("Data bits must be 5, 6, 7 or 8, not {n}.").into()),
        };
        let parity = match self.parity.as_str() {
            "none" | "" => Parity::None, "odd" => Parity::Odd, "even" => Parity::Even,
            p => return Err(format!("Parity must be none, odd or even, not {p:?}.").into()),
        };
        let stop = match self.stop_bits {
            1 => StopBits::One, 2 => StopBits::Two,
            n => return Err(format!("Stop bits must be 1 or 2, not {n}.").into()),
        };
        let flow = match self.flow.as_str() {
            "none" | "" => FlowControl::None, "hardware" => FlowControl::Hardware, "software" => FlowControl::Software,
            f => return Err(format!("Flow control must be none, hardware or software, not {f:?}.").into()),
        };
        if self.baud == 0 {
            return Err("Baud rate must be greater than zero.".into());
        }
        // A short read timeout lets the reader thread notice when the tab is closed.
        Ok(serialport::new(path, self.baud).data_bits(data).parity(parity).stop_bits(stop).flow_control(flow).timeout(Duration::from_millis(100)))
    }
}

/// The write half of an open port, as a `Console`.
struct Port(Box<dyn SerialPort>);

impl Write for Port {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl Console for Port {
    fn set_break(&mut self, on: bool) -> Result<(), Err> {
        if on { self.0.set_break() } else { self.0.clear_break() }.map_err(|e| e.description.into())
    }
}

/// Turn a driver error into something a person can act on.
fn explain(path: &str, e: serialport::Error) -> Err {
    let hint = match &e.kind {
        serialport::ErrorKind::NoDevice => " Is the cable plugged in?",
        serialport::ErrorKind::Io(std::io::ErrorKind::PermissionDenied) if cfg!(windows) => " Another program, such as a terminal or a flashing tool, may already have it open.",
        serialport::ErrorKind::Io(std::io::ErrorKind::PermissionDenied) => " You may need permission: on Linux, add yourself to the dialout (or uucp) group. Another program may also have it open.",
        _ => "",
    };
    format!("Cannot open {path}: {}.{hint}", e.description.trim_end_matches('.')).into()
}

pub fn open(
    path: &str, settings: &Settings, rows: u16, cols: u16,
    on_data: impl Fn(&[u8]) + Send + 'static,
    on_close: impl FnOnce() + Send + 'static,
) -> Result<Session, Err> {
    let port = settings.builder(path)?.open().map_err(|e| explain(path, e))?;
    let reader = port.try_clone().map_err(|e| explain(path, e))?; // its own handle, read on its own thread
    Session::from_console(reader, Box::new(Port(port)), rows, cols, on_data, on_close)
}

/// The serial ports on this machine as (name, description), for the port picker.
pub fn list_ports() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let label = match &p.port_type {
                SerialPortType::UsbPort(u) => {
                    let who = [u.manufacturer.as_deref(), u.product.as_deref()].iter().flatten().copied().collect::<Vec<_>>().join(" ");
                    format!("{} USB {:04X}:{:04X}", who, u.vid, u.pid).trim().to_string()
                }
                SerialPortType::BluetoothPort => "Bluetooth".into(),
                SerialPortType::PciPort => "Built-in".into(),
                SerialPortType::Unknown => String::new(),
            };
            (p.port_name, label)
        })
        .collect();
    // macOS lists every adapter twice (/dev/tty.X and /dev/cu.X). For connecting out to a console, cu.* is the right one.
    if cfg!(target_os = "macos") {
        let names: HashSet<String> = out.iter().map(|(n, _)| n.clone()).collect();
        out.retain(|(n, _)| !n.starts_with("/dev/tty.") || !names.contains(&n.replacen("/dev/tty.", "/dev/cu.", 1)));
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(baud: u32, data: u8, parity: &str, stop: u8, flow: &str) -> Settings {
        Settings { baud, data_bits: data, parity: parity.into(), stop_bits: stop, flow: flow.into() }
    }

    #[test]
    fn framing_reads_like_a_terminal_program() {
        assert_eq!(s(9600, 8, "none", 1, "none").framing(), "9600 8N1");
        assert_eq!(s(115200, 7, "even", 2, "hardware").framing(), "115200 7E2");
        assert_eq!(s(19200, 8, "odd", 1, "software").framing(), "19200 8O1");
    }

    #[test]
    fn every_valid_setting_is_accepted() {
        for data in [5, 6, 7, 8] {
            for parity in ["none", "odd", "even"] {
                for stop in [1, 2] {
                    for flow in ["none", "hardware", "software"] {
                        assert!(s(9600, data, parity, stop, flow).builder("COM1").is_ok(), "{data}{parity}{stop}{flow}");
                    }
                }
            }
        }
    }

    #[test]
    fn invalid_settings_say_what_is_wrong() {
        let msg = |x: Settings| x.builder("COM1").err().map(|e| e.to_string()).unwrap_or_default();
        assert!(msg(s(9600, 9, "none", 1, "none")).contains("Data bits"));
        assert!(msg(s(9600, 8, "mark", 1, "none")).contains("Parity"));
        assert!(msg(s(9600, 8, "none", 3, "none")).contains("Stop bits"));
        assert!(msg(s(9600, 8, "none", 1, "dtr")).contains("Flow control"));
        assert!(msg(s(0, 8, "none", 1, "none")).contains("Baud"));
    }

    #[test]
    fn opening_a_port_that_does_not_exist_fails_with_a_clear_message() {
        let bogus = if cfg!(windows) { "COM250" } else { "/dev/ttyNOPE-does-not-exist" };
        let err = open(bogus, &s(9600, 8, "none", 1, "none"), 40, 120, |_| {}, || {}).err().expect("must fail").to_string();
        assert!(err.starts_with(&format!("Cannot open {bogus}")), "{err}");
    }

    #[test]
    fn listing_ports_never_panics_and_is_sorted() {
        let ports = list_ports();
        eprintln!("serial ports on this machine: {ports:?}");
        let mut sorted = ports.clone();
        sorted.sort();
        assert_eq!(ports, sorted);
    }
}
