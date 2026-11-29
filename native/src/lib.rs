mod account;
#[path = "shared/auth.rs"]
mod auth;
#[path = "shared/guardian.rs"]
mod guardian;
#[path = "shared/http.rs"]
mod http;
#[path = "shared/network.rs"]
mod network;
#[path = "shared/proxy.rs"]
mod proxy;
#[path = "shared/routing.rs"]
mod routing;
#[path = "shared/serverlist.rs"]
mod serverlist;
#[path = "shared/udp.rs"]
mod udp;

use account::FirefoxAccount;
use std::{
    ffi::{CStr, CString, c_char, c_void},
    io,
    net::{Ipv4Addr, SocketAddr},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc as std_mpsc,
    },
    task::{Context, Poll},
    thread::{self, JoinHandle},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;
use tun2proxy::{ArgDns, Args};
use zeroize::Zeroizing;

type PacketWriter = unsafe extern "C" fn(*mut c_void, *const u8, usize);

struct PacketDevice {
    incoming: mpsc::Receiver<Vec<u8>>,
    context: usize,
    writer: PacketWriter,
}

impl AsyncRead for PacketDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.incoming).poll_recv(cx) {
            Poll::Ready(Some(packet)) if packet.len() <= buffer.remaining() => {
                buffer.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Network Extension supplied a packet larger than the configured MTU.",
            ))),
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PacketDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        packet: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if packet.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // The Swift callback copies the packet before returning.
        unsafe { (this.writer)(this.context as *mut c_void, packet.as_ptr(), packet.len()) };
        Poll::Ready(Ok(packet.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct Session {
    proxy: proxy::Proxy,
    stop: CancellationToken,
    worker: Option<JoinHandle<()>>,
    failure: Arc<Mutex<Option<String>>>,
    country: String,
    code: String,
    ip: String,
    place: String,
    network: String,
}

static SESSION: OnceLock<Mutex<Option<Session>>> = OnceLock::new();
static PACKETS: OnceLock<Mutex<Option<mpsc::Sender<Vec<u8>>>>> = OnceLock::new();
static STARTING: AtomicBool = AtomicBool::new(false);

struct StartingReset;

impl Drop for StartingReset {
    fn drop(&mut self) {
        STARTING.store(false, Ordering::Release);
    }
}

fn session() -> &'static Mutex<Option<Session>> {
    SESSION.get_or_init(|| Mutex::new(None))
}

fn packets() -> &'static Mutex<Option<mpsc::Sender<Vec<u8>>>> {
    PACKETS.get_or_init(|| Mutex::new(None))
}

fn text_argument(pointer: *const c_char, name: &str, max: usize) -> Result<String, String> {
    if pointer.is_null() {
        return Err(format!("Missing {name}."));
    }
    let bytes = unsafe { CStr::from_ptr(pointer) }.to_bytes();
    if bytes.len() > max {
        return Err(format!("{name} is too long."));
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| format!("{name} is invalid text."))
}

fn parse_ios_rules(text: &str) -> Result<routing::Rules, String> {
    let rules = routing::Rules::parse(text)?;
    if text.lines().any(|line| {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_ascii_whitespace();
        fields.next() == Some("tun") && fields.next() == Some("kill-switch")
    }) {
        return Err("The system kill switch is unavailable on iOS.".into());
    }
    Ok(rules)
}

fn c_string(value: String) -> *mut c_char {
    CString::new(value)
        .unwrap_or_else(|_| CString::new("Foxray returned invalid text.").unwrap())
        .into_raw()
}

fn guarded_string(operation: impl FnOnce() -> Result<String, String>) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(value)) => c_string(value),
        Ok(Err(error)) => c_string(format!("ERR:{error}")),
        Err(_) => c_string("ERR:Foxray's VPN engine stopped unexpectedly.".into()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_free_string(value: *mut c_char) {
    if !value.is_null() {
        unsafe { drop(CString::from_raw(value)) };
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_connect(
    token: *const c_char,
    country: *const c_char,
    rules: *const c_char,
    context: *mut c_void,
    writer: Option<PacketWriter>,
) -> *mut c_char {
    guarded_string(|| {
        let token = Zeroizing::new(text_argument(token, "account token", 8192)?);
        let country = text_argument(country, "location", 64)?;
        let rules = text_argument(rules, "routing rules", 32_768)?;
        let writer = writer.ok_or("The Network Extension packet writer is unavailable.")?;
        if !auth::valid_vpn_access_token(&token) {
            return Err("Sign in to your Mozilla account again.".into());
        }
        if STARTING.swap(true, Ordering::AcqRel) {
            return Err("VPN is already starting.".into());
        }
        let _starting_reset = StartingReset;
        connect_inner(token, country, rules, context, writer)
    })
}

fn connect_inner(
    token: Zeroizing<String>,
    country: String,
    rules_text: String,
    context: *mut c_void,
    writer: PacketWriter,
) -> Result<String, String> {
    if session()
        .lock()
        .map_err(|_| "VPN session state is unavailable.")?
        .is_some()
    {
        return Err("VPN is already connected.".into());
    }

    let rules = parse_ios_rules(&rules_text)?.load_shield_domains()?;
    let countries = serverlist::fetch_countries()?;
    let fastest = country.is_empty() || country == "fastest";
    let mut candidates = Vec::new();
    for location in &countries {
        if !fastest && location.code != country {
            continue;
        }
        let limit = if fastest { 2 } else { 32 };
        for server in location
            .servers
            .iter()
            .filter(|server| !server.quarantined && server.hostname.ends_with(".fastly-masque.net"))
            .take(limit)
        {
            candidates.push((
                server.hostname.clone(),
                server.port,
                location.name.clone(),
                location.code.clone(),
            ));
        }
    }
    if candidates.is_empty() {
        return Err(if fastest {
            "Mozilla did not provide any available VPN servers.".into()
        } else {
            "Mozilla has no available VPN servers in the selected location.".into()
        });
    }
    candidates.truncate(96);
    let timings = network::rank_endpoints(
        candidates
            .iter()
            .map(|(host, port, _, _)| (host.clone(), *port, None))
            .collect(),
    );
    let best = timings.first().map(|(index, _)| *index).ok_or(
        "Could not reach a Firefox VPN server. Check the internet connection and try again.",
    )?;
    let (hostname, port, display_name, code) = candidates.swap_remove(best);
    let account = FirefoxAccount { auth_token: token };
    let server = serverlist::Server {
        hostname,
        port,
        quarantined: false,
    };
    let proxy = proxy::Proxy::start(
        account,
        server,
        Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        rules,
    )?;
    let info = proxy
        .initial_ip
        .as_ref()
        .ok_or("Foxray could not verify the VPN exit IP.")?;
    let ip = info.address.to_string();
    let place = info.place.clone();
    let network = info.network.clone();
    let local = proxy.local;

    let (input, incoming) = mpsc::channel(2048);
    let (ready, ready_result) = std_mpsc::sync_channel(1);
    let stop = CancellationToken::new();
    let worker_stop = stop.clone();
    let failure = Arc::new(Mutex::new(None));
    let worker_failure = failure.clone();
    let device = PacketDevice {
        incoming,
        context: context as usize,
        writer,
    };
    let mut args = Args::default();
    args.proxy = format!("socks5://{local}")
        .as_str()
        .try_into()
        .map_err(|_| "Could not configure the Foxray VPN proxy.")?;
    args.dns = ArgDns::Virtual;
    args.dns_addr = "198.18.0.2"
        .parse()
        .map_err(|_| "Could not configure the VPN DNS address.")?;
    args.ipv6_enabled = true;

    let worker = thread::Builder::new()
        .name("foxhole-ios-tunnel".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(_) => {
                    if let Ok(mut failure) = worker_failure.lock() {
                        *failure = Some("Could not start the VPN packet engine.".into());
                    }
                    let _ = ready.send(Err("Could not start the VPN packet engine."));
                    return;
                }
            };
            let _ = ready.send(Ok(()));
            let result = runtime.block_on(tun2proxy::run(device, 1500, args, worker_stop.clone()));
            if !worker_stop.is_cancelled() {
                let message = match result {
                    Ok(_) => "VPN packet engine stopped unexpectedly.".to_owned(),
                    Err(error) => format!("VPN packet engine stopped: {error}"),
                };
                if let Ok(mut failure) = worker_failure.lock() {
                    *failure = Some(message);
                }
            }
        })
        .map_err(|_| "Could not start the VPN packet engine.")?;
    match ready_result.recv_timeout(Duration::from_secs(8)) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            stop.cancel();
            let _ = worker.join();
            return Err(error.into());
        }
        Err(_) => {
            stop.cancel();
            let _ = worker.join();
            return Err("Starting the VPN packet engine timed out.".into());
        }
    }

    *packets()
        .lock()
        .map_err(|_| "VPN packet input is unavailable.")? = Some(input);
    let result = serde_json::json!({
        "ok": true,
        "country": &display_name,
        "countryCode": &code,
        "ip": &ip,
        "place": &place,
        "network": &network,
    })
    .to_string();
    *session()
        .lock()
        .map_err(|_| "VPN session state is unavailable.")? = Some(Session {
        proxy,
        stop,
        worker: Some(worker),
        failure,
        country: display_name,
        code,
        ip,
        place,
        network,
    });
    Ok(result)
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_input_packet(data: *const u8, len: usize) -> i32 {
    if data.is_null() || len == 0 || len > 1500 {
        return -1;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let sender = packets().lock().ok()?.clone()?;
        let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
        sender.try_send(bytes).ok()?;
        Some(())
    }));
    match result {
        Ok(Some(())) => 0,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_disconnect() -> *mut c_char {
    guarded_string(|| {
        if let Ok(mut input) = packets().lock() {
            input.take();
        }
        let Some(mut active) = session()
            .lock()
            .map_err(|_| "VPN session state is unavailable.")?
            .take()
        else {
            return Ok(String::new());
        };
        active.stop.cancel();
        if let Some(worker) = active.worker.take() {
            let _ = worker.join();
        }
        active.proxy.stop_and_wait();
        Ok(String::new())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_status() -> *mut c_char {
    guarded_string(|| {
        let guard = session()
            .lock()
            .map_err(|_| "VPN session state is unavailable.")?;
        let Some(active) = guard.as_ref() else {
            return Ok(serde_json::json!({ "connected": false }).to_string());
        };
        let error = active
            .failure
            .lock()
            .ok()
            .and_then(|failure| failure.clone())
            .or_else(|| active.proxy.failure());
        Ok(serde_json::json!({
            "connected": error.is_none(),
            "error": error,
            "country": active.country,
            "countryCode": active.code,
            "ip": active.ip,
            "place": active.place,
            "network": active.network,
            "received": active.proxy.traffic.received.load(Ordering::Relaxed),
            "sent": active.proxy.traffic.sent.load(Ordering::Relaxed),
        })
        .to_string())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_validate_rules(rules: *const c_char) -> *mut c_char {
    guarded_string(|| {
        let rules = text_argument(rules, "routing rules", 32_768)?;
        parse_ios_rules(&rules)?;
        Ok("OK".into())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_bypass_routes(rules: *const c_char) -> *mut c_char {
    guarded_string(|| {
        let text = text_argument(rules, "routing rules", 32_768)?;
        let rules = parse_ios_rules(&text)?;
        let routes = rules
            .bypass
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        serde_json::to_string(&routes)
            .map_err(|_| "Could not encode split tunnel routes.".to_owned())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_regions() -> *mut c_char {
    guarded_string(|| {
        let countries = serverlist::fetch_countries()?;
        Ok(serde_json::Value::Array(
            countries
                .into_iter()
                .filter(|country| {
                    country.servers.iter().any(|server| {
                        !server.quarantined && server.hostname.ends_with(".fastly-masque.net")
                    })
                })
                .map(|country| {
                    serde_json::json!({
                        "code": country.code,
                        "name": country.name,
                        "locked": country.locked,
                    })
                })
                .collect(),
        )
        .to_string())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_ping_locations() -> *mut c_char {
    guarded_string(|| {
        let countries = serverlist::fetch_countries()?;
        let mut endpoints = Vec::new();
        let mut owners = Vec::new();
        for country in countries {
            if let Some(server) = country.servers.iter().find(|server| {
                !server.quarantined && server.hostname.ends_with(".fastly-masque.net")
            }) {
                endpoints.push((server.hostname.clone(), server.port, None));
                owners.push((country.code, country.name, country.locked));
            }
        }
        let ranked = network::rank_endpoints(endpoints);
        let mut best = std::collections::HashMap::<String, (u128, String, bool)>::new();
        for (index, elapsed) in ranked {
            let (code, name, locked) = &owners[index];
            best.entry(code.clone())
                .or_insert((elapsed.as_millis(), name.clone(), *locked));
        }
        let mut locations = best
            .into_iter()
            .map(|(code, (ping, name, locked))| {
                serde_json::json!({ "code": code, "name": name, "locked": locked, "ping": ping })
            })
            .collect::<Vec<_>>();
        locations.sort_by_key(|location| location["ping"].as_u64().unwrap_or(u64::MAX));
        Ok(serde_json::Value::Array(locations).to_string())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn foxhole_ios_refresh_ip() -> *mut c_char {
    guarded_string(|| {
        let local = session()
            .lock()
            .map_err(|_| "VPN session state is unavailable.")?
            .as_ref()
            .map(|active| active.proxy.local)
            .ok_or("Connect to Foxray VPN before refreshing the exit IP.")?;
        let info = network::public_ip(Some(local))?;
        Ok(serde_json::json!({
            "ip": info.address.to_string(),
            "place": info.place,
            "network": info.network,
        })
        .to_string())
    })
}
