#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod asn;
mod dns;
mod docmeta;
mod fingerprint;
mod geopath;
mod gitid;
mod i18n;
mod idpivot;
mod mail;
mod mention;
mod org;
mod org_catalog;
mod org_probe;
mod pivot;
mod portscan;
mod pubpaths;
mod subdomain;
mod tech;
mod tls;
mod traceroute;
mod whois;

use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Color32, ColorImage, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Frame,
    Key, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, TextureHandle,
    TextureOptions, Ui, Vec2, ViewportBuilder, ViewportCommand,
};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

use asn::{AsnError, AsnReport, AsnResult};
use dns::{DnsError, DnsReport, DnsResult};
use docmeta::{DocMetaError, DocMetaEvent, DocMetaLog, DocMetaReport, DocMetaResult};
use fingerprint::{FingerprintError, FingerprintReport, FingerprintResult};
use geopath::{GeoPathError, GeoPathEvent, GeoPathLog, GeoPathReport, GeoPathResult};
use gitid::{
    GitIdError, GitIdEvent, GitIdLog, GitIdReport, GitIdResult, GitIdSourceKind,
};
use i18n::t;
use idpivot::{
    IdPivotError, IdPivotEvent, IdPivotLog, IdPivotReport, IdPivotResult,
};
use mail::{MailError, MailEvent, MailLog, MailReport, MailResult};
use mention::{MentionError, MentionEvent, MentionLog, MentionReport, MentionResult};
use org::{OrgError, OrgEvent, OrgLog, OrgReport, OrgResult};
use pivot::{PivotError, PivotReport, PivotResult};
use portscan::{PortPreset, PortState, PortscanError, PortscanReport, PortscanResult};
use pubpaths::{PubPathsError, PubPathsEvent, PubPathsLog, PubPathsReport, PubPathsResult};
use subdomain::{SubdomainError, SubdomainReport, SubdomainResult};
use tech::{TechError, TechEvent, TechLog, TechReport, TechResult};
use tls::{TlsErrorKind, TlsReport, TlsResult};
use traceroute::{HopKind, TracerouteError, TracerouteReport, TracerouteResult};
use whois::{LookupSource, WhoisError, WhoisReport, WhoisResult};

const BG: Color32 = Color32::from_rgb(0x18, 0x19, 0x1B);
const BORDER: Color32 = Color32::from_rgb(0x2D, 0x2F, 0x36);
const CARD_BG: Color32 = Color32::from_rgb(0x1C, 0x1D, 0x20);
const CARD_BG_HOVER: Color32 = Color32::from_rgb(0x22, 0x23, 0x27);
const CARD_TEXT: Color32 = Color32::from_rgb(0xE8, 0xE9, 0xED);
const TITLE: Color32 = Color32::from_rgb(0x7D, 0x82, 0x8D);
const CLOSE: Color32 = Color32::from_rgb(0xFF, 0x5F, 0x56);
const CLOSE_HOVER: Color32 = Color32::from_rgb(0xE0, 0x44, 0x3E);
const MIN: Color32 = Color32::from_rgb(0xFF, 0xBD, 0x2E);
const MIN_HOVER: Color32 = Color32::from_rgb(0xDE, 0xA1, 0x23);

const TITLE_BAR_H: f32 = 30.0;
const WINDOW_RADIUS: u8 = 10;
const TOAST_ENTER: Duration = Duration::from_millis(280);
const TOAST_HOLD: Duration = Duration::from_millis(2400);
const TOAST_EXIT: Duration = Duration::from_millis(240);
const TOAST_MAX: usize = 4;
const TOAST_OK: Color32 = Color32::from_rgb(0x3D, 0xA5, 0x6A);
const TOAST_ERR: Color32 = Color32::from_rgb(0xE0, 0x7A, 0x5F);
const PRESET_CUSTOM: Color32 = Color32::from_rgb(0xC9, 0x8A, 0x2E);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ToastKind {
    Success,
    Error,
}

struct Toast {
    kind: ToastKind,
    message_key: &'static str,
    created: Instant,
    /// Set when the user dismisses; drives the slide-out independently of hold time.
    leaving_at: Option<Instant>,
}

/// Home module lattice margins / gaps.
const GRID_MARGIN: f32 = 24.0;
const GRID_GAP: f32 = 12.0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Home,
    Whois,
    Asn,
    Dns,
    Tls,
    Subdomain,
    PortScan,
    Traceroute,
    Pivot,
    Fingerprint,
    GitId,
    IdPivot,
    Mail,
    Org,
    DocMeta,
    PubPaths,
    Tech,
    GeoPath,
    Mention,
}

#[derive(Clone, Copy)]
enum ModuleIcon {
    Whois,
    Asn,
    Dns,
    Tls,
    Subdomain,
    PortScan,
    Traceroute,
    Pivot,
    Fingerprint,
    GitId,
    IdPivot,
    Mail,
    Org,
    DocMeta,
    PubPaths,
    Tech,
    GeoPath,
    Mention,
}

struct ModuleCard {
    title_key: &'static str,
    icon: ModuleIcon,
    route: Route,
}

/// Active modules only — no empty placeholders.
const MODULES: &[ModuleCard] = &[
    ModuleCard {
        title_key: "Module.WhoisLookup",
        icon: ModuleIcon::Whois,
        route: Route::Whois,
    },
    ModuleCard {
        title_key: "Module.AsnIntel",
        icon: ModuleIcon::Asn,
        route: Route::Asn,
    },
    ModuleCard {
        title_key: "Module.DnsLookup",
        icon: ModuleIcon::Dns,
        route: Route::Dns,
    },
    ModuleCard {
        title_key: "Module.TlsCert",
        icon: ModuleIcon::Tls,
        route: Route::Tls,
    },
    ModuleCard {
        title_key: "Module.SubdomainScan",
        icon: ModuleIcon::Subdomain,
        route: Route::Subdomain,
    },
    ModuleCard {
        title_key: "Module.PortScan",
        icon: ModuleIcon::PortScan,
        route: Route::PortScan,
    },
    ModuleCard {
        title_key: "Module.Traceroute",
        icon: ModuleIcon::Traceroute,
        route: Route::Traceroute,
    },
    ModuleCard {
        title_key: "Module.Pivot",
        icon: ModuleIcon::Pivot,
        route: Route::Pivot,
    },
    ModuleCard {
        title_key: "Module.Fingerprint",
        icon: ModuleIcon::Fingerprint,
        route: Route::Fingerprint,
    },
    ModuleCard {
        title_key: "Module.GitId",
        icon: ModuleIcon::GitId,
        route: Route::GitId,
    },
    ModuleCard {
        title_key: "Module.IdPivot",
        icon: ModuleIcon::IdPivot,
        route: Route::IdPivot,
    },
    ModuleCard {
        title_key: "Module.MailIntel",
        icon: ModuleIcon::Mail,
        route: Route::Mail,
    },
    ModuleCard {
        title_key: "Module.OrgFootprint",
        icon: ModuleIcon::Org,
        route: Route::Org,
    },
    ModuleCard {
        title_key: "Module.DocMeta",
        icon: ModuleIcon::DocMeta,
        route: Route::DocMeta,
    },
    ModuleCard {
        title_key: "Module.PubPaths",
        icon: ModuleIcon::PubPaths,
        route: Route::PubPaths,
    },
    ModuleCard {
        title_key: "Module.Tech",
        icon: ModuleIcon::Tech,
        route: Route::Tech,
    },
    ModuleCard {
        title_key: "Module.GeoPath",
        icon: ModuleIcon::GeoPath,
        route: Route::GeoPath,
    },
    ModuleCard {
        title_key: "Module.Mention",
        icon: ModuleIcon::Mention,
        route: Route::Mention,
    },
];

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_inner_size([1024.0, 560.0])
            .with_min_inner_size([1024.0, 560.0])
            .with_max_inner_size([1024.0, 560.0])
            .with_resizable(false)
            .with_maximize_button(false)
            .with_decorations(false)
            .with_transparent(true)
            .with_title(t("App.Title")),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };

    eframe::run_native(
        t("App.Title"),
        options,
        Box::new(|cc| Ok(Box::new(TraceXApp::new(cc)))),
    )
}

struct TraceXApp {
    dwm_ready: bool,
    route: Route,
    icon_whois: TextureHandle,
    icon_asn: TextureHandle,
    icon_dns: TextureHandle,
    icon_tls: TextureHandle,
    icon_subdomain: TextureHandle,
    icon_portscan: TextureHandle,
    icon_traceroute: TextureHandle,
    icon_pivot: TextureHandle,
    icon_fingerprint: TextureHandle,
    icon_gitid: TextureHandle,
    icon_idpivot: TextureHandle,
    icon_mail: TextureHandle,
    icon_org: TextureHandle,
    icon_docmeta: TextureHandle,
    icon_pubpaths: TextureHandle,
    icon_tech: TextureHandle,
    icon_geopath: TextureHandle,
    icon_mention: TextureHandle,
    toasts: Vec<Toast>,
    whois_target: String,
    whois_report: Option<WhoisReport>,
    whois_busy: bool,
    whois_rx: Option<Receiver<WhoisResult>>,
    asn_target: String,
    asn_report: Option<AsnReport>,
    asn_busy: bool,
    asn_rx: Option<Receiver<AsnResult>>,
    dns_target: String,
    dns_report: Option<DnsReport>,
    dns_busy: bool,
    dns_rx: Option<Receiver<DnsResult>>,
    tls_target: String,
    tls_report: Option<TlsReport>,
    tls_busy: bool,
    tls_rx: Option<Receiver<TlsResult>>,
    subdomain_target: String,
    subdomain_report: Option<SubdomainReport>,
    subdomain_busy: bool,
    subdomain_rx: Option<Receiver<SubdomainResult>>,
    portscan_target: String,
    portscan_ports: String,
    portscan_preset: PortPreset,
    portscan_report: Option<PortscanReport>,
    portscan_busy: bool,
    portscan_rx: Option<Receiver<PortscanResult>>,
    traceroute_target: String,
    traceroute_max_hops: String,
    traceroute_report: Option<TracerouteReport>,
    traceroute_busy: bool,
    traceroute_rx: Option<Receiver<TracerouteResult>>,
    pivot_target: String,
    pivot_report: Option<PivotReport>,
    pivot_busy: bool,
    pivot_rx: Option<Receiver<PivotResult>>,
    fingerprint_target: String,
    fingerprint_report: Option<FingerprintReport>,
    fingerprint_busy: bool,
    fingerprint_rx: Option<Receiver<FingerprintResult>>,
    gitid_target: String,
    gitid_limit: String,
    gitid_report: Option<GitIdReport>,
    gitid_busy: bool,
    gitid_logs: Vec<String>,
    gitid_rx: Option<Receiver<GitIdEvent>>,
    idpivot_target: String,
    idpivot_limit: String,
    idpivot_report: Option<IdPivotReport>,
    idpivot_busy: bool,
    idpivot_logs: Vec<String>,
    idpivot_rx: Option<Receiver<IdPivotEvent>>,
    mail_target: String,
    mail_report: Option<MailReport>,
    mail_busy: bool,
    mail_logs: Vec<String>,
    mail_rx: Option<Receiver<MailEvent>>,
    org_target: String,
    org_report: Option<OrgReport>,
    org_busy: bool,
    org_logs: Vec<String>,
    org_rx: Option<Receiver<OrgEvent>>,
    docmeta_target: String,
    docmeta_report: Option<DocMetaReport>,
    docmeta_busy: bool,
    docmeta_logs: Vec<String>,
    docmeta_rx: Option<Receiver<DocMetaEvent>>,
    pubpaths_target: String,
    pubpaths_report: Option<PubPathsReport>,
    pubpaths_busy: bool,
    pubpaths_logs: Vec<String>,
    pubpaths_rx: Option<Receiver<PubPathsEvent>>,
    tech_target: String,
    tech_report: Option<TechReport>,
    tech_busy: bool,
    tech_logs: Vec<String>,
    tech_rx: Option<Receiver<TechEvent>>,
    geopath_target: String,
    geopath_report: Option<GeoPathReport>,
    geopath_busy: bool,
    geopath_logs: Vec<String>,
    geopath_rx: Option<Receiver<GeoPathEvent>>,
    mention_target: String,
    mention_report: Option<MentionReport>,
    mention_busy: bool,
    mention_logs: Vec<String>,
    mention_rx: Option<Receiver<MentionEvent>>,
}

impl TraceXApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_fonts(&cc.egui_ctx);
        configure_style(&cc.egui_ctx);
        play_open_click();
        Self {
            dwm_ready: false,
            route: Route::Home,
            icon_whois: load_png_texture(
                &cc.egui_ctx,
                "icon_whois",
                include_bytes!("../assets/icons/whois.png"),
            ),
            icon_asn: load_png_texture(
                &cc.egui_ctx,
                "icon_asn",
                include_bytes!("../assets/icons/asn.png"),
            ),
            icon_dns: load_png_texture(
                &cc.egui_ctx,
                "icon_dns",
                include_bytes!("../assets/icons/dns.png"),
            ),
            icon_tls: load_png_texture(
                &cc.egui_ctx,
                "icon_tls",
                include_bytes!("../assets/icons/tls.png"),
            ),
            icon_subdomain: load_png_texture(
                &cc.egui_ctx,
                "icon_subdomain",
                include_bytes!("../assets/icons/subdomain.png"),
            ),
            icon_portscan: load_png_texture(
                &cc.egui_ctx,
                "icon_portscan",
                include_bytes!("../assets/icons/portscan.png"),
            ),
            icon_traceroute: load_png_texture(
                &cc.egui_ctx,
                "icon_traceroute",
                include_bytes!("../assets/icons/traceroute.png"),
            ),
            icon_pivot: load_png_texture(
                &cc.egui_ctx,
                "icon_pivot",
                include_bytes!("../assets/icons/pivot.png"),
            ),
            icon_fingerprint: load_png_texture(
                &cc.egui_ctx,
                "icon_fingerprint",
                include_bytes!("../assets/icons/fingerprint.png"),
            ),
            icon_gitid: load_png_texture(
                &cc.egui_ctx,
                "icon_gitid",
                include_bytes!("../assets/icons/gitid.png"),
            ),
            icon_idpivot: load_png_texture(
                &cc.egui_ctx,
                "icon_idpivot",
                include_bytes!("../assets/icons/idpivot.png"),
            ),
            icon_mail: load_png_texture(
                &cc.egui_ctx,
                "icon_mail",
                include_bytes!("../assets/icons/mail.png"),
            ),
            icon_org: load_png_texture(
                &cc.egui_ctx,
                "icon_org",
                include_bytes!("../assets/icons/org.png"),
            ),
            icon_docmeta: load_png_texture(
                &cc.egui_ctx,
                "icon_docmeta",
                include_bytes!("../assets/icons/docmeta.png"),
            ),
            icon_pubpaths: load_png_texture(
                &cc.egui_ctx,
                "icon_pubpaths",
                include_bytes!("../assets/icons/pubpaths.png"),
            ),
            icon_tech: load_png_texture(
                &cc.egui_ctx,
                "icon_tech",
                include_bytes!("../assets/icons/tech.png"),
            ),
            icon_geopath: load_png_texture(
                &cc.egui_ctx,
                "icon_geopath",
                include_bytes!("../assets/icons/geopath.png"),
            ),
            icon_mention: load_png_texture(
                &cc.egui_ctx,
                "icon_mention",
                include_bytes!("../assets/icons/mention.png"),
            ),
            toasts: Vec::new(),
            whois_target: String::new(),
            whois_report: None,
            whois_busy: false,
            whois_rx: None,
            asn_target: String::new(),
            asn_report: None,
            asn_busy: false,
            asn_rx: None,
            dns_target: String::new(),
            dns_report: None,
            dns_busy: false,
            dns_rx: None,
            tls_target: String::new(),
            tls_report: None,
            tls_busy: false,
            tls_rx: None,
            subdomain_target: String::new(),
            subdomain_report: None,
            subdomain_busy: false,
            subdomain_rx: None,
            portscan_target: String::new(),
            portscan_ports: portscan::default_ports_text().to_string(),
            portscan_preset: PortPreset::Common,
            portscan_report: None,
            portscan_busy: false,
            portscan_rx: None,
            traceroute_target: String::new(),
            traceroute_max_hops: traceroute::default_max_hops_text(),
            traceroute_report: None,
            traceroute_busy: false,
            traceroute_rx: None,
            pivot_target: String::new(),
            pivot_report: None,
            pivot_busy: false,
            pivot_rx: None,
            fingerprint_target: String::new(),
            fingerprint_report: None,
            fingerprint_busy: false,
            fingerprint_rx: None,
            gitid_target: String::new(),
            gitid_limit: gitid::default_max_commits_text(),
            gitid_report: None,
            gitid_busy: false,
            gitid_logs: Vec::new(),
            gitid_rx: None,
            idpivot_target: String::new(),
            idpivot_limit: idpivot::default_hit_cap_text(),
            idpivot_report: None,
            idpivot_busy: false,
            idpivot_logs: Vec::new(),
            idpivot_rx: None,
            mail_target: String::new(),
            mail_report: None,
            mail_busy: false,
            mail_logs: Vec::new(),
            mail_rx: None,
            org_target: String::new(),
            org_report: None,
            org_busy: false,
            org_logs: Vec::new(),
            org_rx: None,
            docmeta_target: String::new(),
            docmeta_report: None,
            docmeta_busy: false,
            docmeta_logs: Vec::new(),
            docmeta_rx: None,
            pubpaths_target: String::new(),
            pubpaths_report: None,
            pubpaths_busy: false,
            pubpaths_logs: Vec::new(),
            pubpaths_rx: None,
            tech_target: String::new(),
            tech_report: None,
            tech_busy: false,
            tech_logs: Vec::new(),
            tech_rx: None,
            geopath_target: String::new(),
            geopath_report: None,
            geopath_busy: false,
            geopath_logs: Vec::new(),
            geopath_rx: None,
            mention_target: String::new(),
            mention_report: None,
            mention_busy: false,
            mention_logs: Vec::new(),
            mention_rx: None,
        }
    }

    fn push_toast(&mut self, kind: ToastKind, message_key: &'static str) {
        if self.toasts.len() >= TOAST_MAX {
            // Oldest slides out instead of vanishing.
            if self.toasts[0].leaving_at.is_none() {
                self.toasts[0].leaving_at = Some(Instant::now());
            }
        }
        self.toasts.push(Toast {
            kind,
            message_key,
            created: Instant::now(),
            leaving_at: None,
        });
    }

    fn draw_toasts(&mut self, ui: &mut Ui, chrome: Rect) {
        let life = TOAST_ENTER + TOAST_HOLD + TOAST_EXIT;
        self.toasts.retain(|toast| match toast.leaving_at {
            Some(left) => left.elapsed() < TOAST_EXIT,
            None => toast.created.elapsed() < life,
        });
        if self.toasts.is_empty() {
            return;
        }
        // Keep animating while any toast is sliding.
        ui.ctx().request_repaint_after(Duration::from_millis(16));

        let font = FontId::new(13.0, FontFamily::Name("Inter".into()));
        let pad_x = 14.0_f32;
        let pad_y = 10.0_f32;
        let mut y = chrome.max.y - 18.0;
        let mut dismiss: Option<usize> = None;

        for (index, toast) in self.toasts.iter().enumerate().rev() {
            let text = t(toast.message_key);
            let galley = ui.fonts(|f| f.layout_no_wrap(text.to_owned(), font.clone(), CARD_TEXT));
            let width = (galley.size().x + pad_x * 2.0 + 10.0).clamp(168.0, 420.0);
            let height = galley.size().y + pad_y * 2.0;
            y -= height;

            let (slide, alpha) = toast_motion(toast, width);
            let rest_x = chrome.max.x - 18.0 - width;
            let rect = Rect::from_min_size(
                Pos2::new(rest_x + slide, y),
                Vec2::new(width, height),
            );

            let accent = match toast.kind {
                ToastKind::Success => TOAST_OK,
                ToastKind::Error => TOAST_ERR,
            };
            let fill = with_alpha(CARD_BG, alpha);
            let border = with_alpha(BORDER, alpha);
            let accent_fill = with_alpha(accent, alpha);
            let text_color = with_alpha(CARD_TEXT, alpha);

            ui.painter().rect(
                rect,
                CornerRadius::ZERO,
                fill,
                Stroke::new(1.0_f32, border),
                StrokeKind::Inside,
            );
            ui.painter().rect(
                Rect::from_min_size(rect.min, Vec2::new(3.0, rect.height())),
                CornerRadius::ZERO,
                accent_fill,
                Stroke::NONE,
                StrokeKind::Inside,
            );
            let galley = ui.fonts(|f| f.layout_no_wrap(text.to_owned(), font.clone(), text_color));
            ui.painter().galley(
                Pos2::new(rect.min.x + pad_x + 4.0, rect.min.y + pad_y),
                galley,
                text_color,
            );

            let id = ui.id().with(("toast", index, toast.message_key, toast.created));
            if ui.interact(rect, id, Sense::click()).clicked() && toast.leaving_at.is_none() {
                dismiss = Some(index);
            }

            y -= 8.0;
        }

        if let Some(index) = dismiss {
            self.toasts[index].leaving_at = Some(Instant::now());
        }

        // Auto-start exit after hold so the slide-out is intentional, not a hard cut.
        let enter_hold = TOAST_ENTER + TOAST_HOLD;
        for toast in &mut self.toasts {
            if toast.leaving_at.is_none() && toast.created.elapsed() >= enter_hold {
                toast.leaving_at = Some(Instant::now());
            }
        }
    }

    fn poll_whois(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.whois_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.whois_busy = false;
                self.whois_rx = None;
                match result {
                    Ok(report) => {
                        self.whois_report = Some(report);
                        
                    }
                    Err(err) => {
                        self.whois_report = None;
                        self.push_toast(ToastKind::Error, whois_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.whois_busy = false;
                self.whois_rx = None;
                self.push_toast(ToastKind::Error, "Page.Whois.Error.Network");
            }
        }
    }

    fn poll_dns(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.dns_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.dns_busy = false;
                self.dns_rx = None;
                match result {
                    Ok(report) => {
                        self.dns_report = Some(report);
                        
                    }
                    Err(err) => {
                        self.dns_report = None;
                        self.push_toast(ToastKind::Error, dns_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.dns_busy = false;
                self.dns_rx = None;
                self.push_toast(ToastKind::Error, "Page.Dns.Error.Network");
            }
        }
    }

    fn start_whois_lookup(&mut self) {
        if self.whois_busy {
            return;
        }
        let target = self.whois_target.clone();
        let (tx, rx) = mpsc::channel();
        self.whois_rx = Some(rx);
        self.whois_busy = true;
        
        self.whois_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(whois::lookup(&target));
        });
    }

    fn start_dns_lookup(&mut self) {
        if self.dns_busy {
            return;
        }
        let target = self.dns_target.clone();
        let (tx, rx) = mpsc::channel();
        self.dns_rx = Some(rx);
        self.dns_busy = true;
        
        self.dns_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(dns::lookup(&target));
        });
    }

    fn export_dns_report(&mut self) {
        let Some(report) = self.dns_report.as_ref() else {
            return;
        };
        match export_report_json("dns", &report.target, report) {
            ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
            ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
            ExportOutcome::Canceled => {}
        }
    }

    fn poll_tls(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.tls_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.tls_busy = false;
                self.tls_rx = None;
                match result {
                    Ok(report) => {
                        self.tls_report = Some(report);
                        
                    }
                    Err(err) => {
                        self.tls_report = None;
                        self.push_toast(ToastKind::Error, tls_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.tls_busy = false;
                self.tls_rx = None;
                self.push_toast(ToastKind::Error, "Page.Tls.Error.Network");
            }
        }
    }

    fn start_tls_lookup(&mut self) {
        if self.tls_busy {
            return;
        }
        let target = self.tls_target.clone();
        let (tx, rx) = mpsc::channel();
        self.tls_rx = Some(rx);
        self.tls_busy = true;
        
        self.tls_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(tls::lookup(&target));
        });
    }

    fn poll_subdomain(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.subdomain_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.subdomain_busy = false;
                self.subdomain_rx = None;
                match result {
                    Ok(report) => {
                        self.subdomain_report = Some(report);
                        
                    }
                    Err(err) => {
                        self.subdomain_report = None;
                        self.push_toast(ToastKind::Error, subdomain_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.subdomain_busy = false;
                self.subdomain_rx = None;
                self.push_toast(ToastKind::Error, "Page.Subdomain.Error.Network");
            }
        }
    }

    fn start_subdomain_lookup(&mut self) {
        if self.subdomain_busy {
            return;
        }
        let target = self.subdomain_target.clone();
        let (tx, rx) = mpsc::channel();
        self.subdomain_rx = Some(rx);
        self.subdomain_busy = true;
        
        self.subdomain_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(subdomain::lookup(&target));
        });
    }

    fn export_subdomain_report(&mut self) {
        let Some(report) = self.subdomain_report.as_ref() else {
            return;
        };
        match export_report_json("subdomain", &report.target, report) {
            ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
            ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
            ExportOutcome::Canceled => {}
        }
    }

    fn poll_portscan(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.portscan_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.portscan_busy = false;
                self.portscan_rx = None;
                match result {
                    Ok(report) => {
                        self.portscan_report = Some(report);
                        
                    }
                    Err(err) => {
                        self.portscan_report = None;
                        self.push_toast(ToastKind::Error, portscan_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.portscan_busy = false;
                self.portscan_rx = None;
                self.push_toast(ToastKind::Error, "Page.PortScan.Error.Network");
            }
        }
    }

    fn start_portscan_lookup(&mut self) {
        if self.portscan_busy {
            return;
        }
        let target = self.portscan_target.clone();
        let ports = self.portscan_ports.clone();
        let (tx, rx) = mpsc::channel();
        self.portscan_rx = Some(rx);
        self.portscan_busy = true;
        
        self.portscan_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(portscan::lookup(&target, &ports));
        });
    }

    fn poll_traceroute(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.traceroute_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.traceroute_busy = false;
                self.traceroute_rx = None;
                match result {
                    Ok(report) => {
                        self.traceroute_report = Some(report);
                        
                    }
                    Err(err) => {
                        self.traceroute_report = None;
                        self.push_toast(ToastKind::Error, traceroute_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.traceroute_busy = false;
                self.traceroute_rx = None;
                self.push_toast(ToastKind::Error, "Page.Traceroute.Error.Network");
            }
        }
    }

    fn start_traceroute_lookup(&mut self) {
        if self.traceroute_busy {
            return;
        }
        let target = self.traceroute_target.clone();
        let max_hops = self.traceroute_max_hops.clone();
        let (tx, rx) = mpsc::channel();
        self.traceroute_rx = Some(rx);
        self.traceroute_busy = true;
        
        self.traceroute_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(traceroute::lookup(&target, &max_hops));
        });
    }

    fn poll_pivot(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.pivot_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.pivot_busy = false;
                self.pivot_rx = None;
                match result {
                    Ok(report) => {
                        self.pivot_report = Some(report);
                    }
                    Err(err) => {
                        self.pivot_report = None;
                        self.push_toast(ToastKind::Error, pivot_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pivot_busy = false;
                self.pivot_rx = None;
                self.push_toast(ToastKind::Error, "Page.Pivot.Error.Network");
            }
        }
    }

    fn start_pivot_lookup(&mut self) {
        if self.pivot_busy {
            return;
        }
        let target = self.pivot_target.clone();
        let (tx, rx) = mpsc::channel();
        self.pivot_rx = Some(rx);
        self.pivot_busy = true;
        self.pivot_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(pivot::lookup(&target));
        });
    }

    fn poll_fingerprint(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.fingerprint_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.fingerprint_busy = false;
                self.fingerprint_rx = None;
                match result {
                    Ok(report) => {
                        self.fingerprint_report = Some(report);
                    }
                    Err(err) => {
                        self.fingerprint_report = None;
                        self.push_toast(ToastKind::Error, fingerprint_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.fingerprint_busy = false;
                self.fingerprint_rx = None;
                self.push_toast(ToastKind::Error, "Page.Fingerprint.Error.Network");
            }
        }
    }

    fn start_fingerprint_lookup(&mut self) {
        if self.fingerprint_busy {
            return;
        }
        let target = self.fingerprint_target.clone();
        let (tx, rx) = mpsc::channel();
        self.fingerprint_rx = Some(rx);
        self.fingerprint_busy = true;
        self.fingerprint_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(fingerprint::lookup(&target));
        });
    }

    fn poll_asn(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.asn_rx.as_ref() else {
            return;
        };
        match rx.try_recv() {
            Ok(result) => {
                self.asn_busy = false;
                self.asn_rx = None;
                match result {
                    Ok(report) => {
                        self.asn_report = Some(report);
                    }
                    Err(err) => {
                        self.asn_report = None;
                        self.push_toast(ToastKind::Error, asn_error_key(err));
                    }
                }
                ctx.request_repaint();
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(50));
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.asn_busy = false;
                self.asn_rx = None;
                self.push_toast(ToastKind::Error, "Page.Asn.Error.Network");
            }
        }
    }

    fn start_asn_lookup(&mut self) {
        if self.asn_busy {
            return;
        }
        let target = self.asn_target.clone();
        let (tx, rx) = mpsc::channel();
        self.asn_rx = Some(rx);
        self.asn_busy = true;
        self.asn_report = None;
        std::thread::spawn(move || {
            let _ = tx.send(asn::lookup(&target));
        });
    }

    fn poll_gitid(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.gitid_rx.as_ref() else {
            return;
        };
        let mut finished: Option<GitIdResult> = None;
        loop {
            match rx.try_recv() {
                Ok(GitIdEvent::Log(log)) => {
                    self.gitid_logs.push(format_gitid_log(&log));
                    if self.gitid_logs.len() > 300 {
                        let drain = self.gitid_logs.len() - 300;
                        self.gitid_logs.drain(0..drain);
                    }
                }
                Ok(GitIdEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.gitid_busy = false;
                    self.gitid_rx = None;
                    self.push_toast(ToastKind::Error, "Page.GitId.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.gitid_busy = false;
            self.gitid_rx = None;
            match result {
                Ok(report) => {
                    self.gitid_report = Some(report);
                }
                Err(err) => {
                    self.gitid_report = None;
                    let key = gitid_error_key(err);
                    self.gitid_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.gitid_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_gitid_lookup(&mut self) {
        if self.gitid_busy {
            return;
        }
        let max_commits = match gitid::parse_max_commits(&self.gitid_limit) {
            Ok(n) => n,
            Err(err) => {
                self.push_toast(ToastKind::Error, gitid_error_key(err));
                return;
            }
        };
        let target = self.gitid_target.clone();
        let (tx, rx) = mpsc::channel();
        self.gitid_rx = Some(rx);
        self.gitid_busy = true;
        self.gitid_report = None;
        self.gitid_logs.clear();
        std::thread::spawn(move || {
            let result = gitid::analyze(&target, max_commits, &tx);
            let _ = tx.send(GitIdEvent::Finished(result));
        });
    }

    fn poll_idpivot(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.idpivot_rx.as_ref() else {
            return;
        };
        let mut finished: Option<IdPivotResult> = None;
        loop {
            match rx.try_recv() {
                Ok(IdPivotEvent::Log(log)) => {
                    self.idpivot_logs.push(format_idpivot_log(&log));
                    if self.idpivot_logs.len() > 300 {
                        let drain = self.idpivot_logs.len() - 300;
                        self.idpivot_logs.drain(0..drain);
                    }
                }
                Ok(IdPivotEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.idpivot_busy = false;
                    self.idpivot_rx = None;
                    self.push_toast(ToastKind::Error, "Page.IdPivot.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.idpivot_busy = false;
            self.idpivot_rx = None;
            match result {
                Ok(report) => {
                    self.idpivot_report = Some(report);
                }
                Err(err) => {
                    self.idpivot_report = None;
                    let key = idpivot_error_key(err);
                    self.idpivot_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.idpivot_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_idpivot_lookup(&mut self) {
        if self.idpivot_busy {
            return;
        }
        let hit_cap = match idpivot::parse_hit_cap(&self.idpivot_limit) {
            Ok(n) => n,
            Err(err) => {
                self.push_toast(ToastKind::Error, idpivot_error_key(err));
                return;
            }
        };
        let target = self.idpivot_target.clone();
        let (tx, rx) = mpsc::channel();
        self.idpivot_rx = Some(rx);
        self.idpivot_busy = true;
        self.idpivot_report = None;
        self.idpivot_logs.clear();
        std::thread::spawn(move || {
            let result = idpivot::analyze(&target, hit_cap, &tx);
            let _ = tx.send(IdPivotEvent::Finished(result));
        });
    }

    fn poll_mail(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.mail_rx.as_ref() else {
            return;
        };
        let mut finished: Option<MailResult> = None;
        loop {
            match rx.try_recv() {
                Ok(MailEvent::Log(log)) => {
                    self.mail_logs.push(format_mail_log(&log));
                    if self.mail_logs.len() > 300 {
                        let drain = self.mail_logs.len() - 300;
                        self.mail_logs.drain(0..drain);
                    }
                }
                Ok(MailEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.mail_busy = false;
                    self.mail_rx = None;
                    self.push_toast(ToastKind::Error, "Page.Mail.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.mail_busy = false;
            self.mail_rx = None;
            match result {
                Ok(report) => {
                    self.mail_report = Some(report);
                }
                Err(err) => {
                    self.mail_report = None;
                    let key = mail_error_key(err);
                    self.mail_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.mail_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_mail_lookup(&mut self) {
        if self.mail_busy {
            return;
        }
        let target = self.mail_target.clone();
        let (tx, rx) = mpsc::channel();
        self.mail_rx = Some(rx);
        self.mail_busy = true;
        self.mail_report = None;
        self.mail_logs.clear();
        std::thread::spawn(move || {
            let result = mail::lookup(&target, &tx);
            let _ = tx.send(MailEvent::Finished(result));
        });
    }

    fn poll_org(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.org_rx.as_ref() else {
            return;
        };
        let mut finished: Option<OrgResult> = None;
        loop {
            match rx.try_recv() {
                Ok(OrgEvent::Log(log)) => {
                    self.org_logs.push(format_org_log(&log));
                    if self.org_logs.len() > 300 {
                        let drain = self.org_logs.len() - 300;
                        self.org_logs.drain(0..drain);
                    }
                }
                Ok(OrgEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.org_busy = false;
                    self.org_rx = None;
                    self.push_toast(ToastKind::Error, "Page.Org.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.org_busy = false;
            self.org_rx = None;
            match result {
                Ok(report) => {
                    self.org_report = Some(report);
                }
                Err(err) => {
                    self.org_report = None;
                    let key = org_error_key(err);
                    self.org_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.org_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_org_lookup(&mut self) {
        if self.org_busy {
            return;
        }
        let target = self.org_target.clone();
        let (tx, rx) = mpsc::channel();
        self.org_rx = Some(rx);
        self.org_busy = true;
        self.org_report = None;
        self.org_logs.clear();
        std::thread::spawn(move || {
            let result = org::lookup(&target, &tx);
            let _ = tx.send(OrgEvent::Finished(result));
        });
    }

    fn poll_docmeta(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.docmeta_rx.as_ref() else {
            return;
        };
        let mut finished: Option<DocMetaResult> = None;
        loop {
            match rx.try_recv() {
                Ok(DocMetaEvent::Log(log)) => {
                    self.docmeta_logs.push(format_docmeta_log(&log));
                    if self.docmeta_logs.len() > 300 {
                        let drain = self.docmeta_logs.len() - 300;
                        self.docmeta_logs.drain(0..drain);
                    }
                }
                Ok(DocMetaEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.docmeta_busy = false;
                    self.docmeta_rx = None;
                    self.push_toast(ToastKind::Error, "Page.DocMeta.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.docmeta_busy = false;
            self.docmeta_rx = None;
            match result {
                Ok(report) => self.docmeta_report = Some(report),
                Err(err) => {
                    self.docmeta_report = None;
                    let key = docmeta_error_key(err);
                    self.docmeta_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.docmeta_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_docmeta_lookup(&mut self) {
        if self.docmeta_busy {
            return;
        }
        let target = self.docmeta_target.clone();
        let (tx, rx) = mpsc::channel();
        self.docmeta_rx = Some(rx);
        self.docmeta_busy = true;
        self.docmeta_report = None;
        self.docmeta_logs.clear();
        std::thread::spawn(move || {
            let result = docmeta::lookup(&target, &tx);
            let _ = tx.send(DocMetaEvent::Finished(result));
        });
    }

    fn poll_pubpaths(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.pubpaths_rx.as_ref() else {
            return;
        };
        let mut finished: Option<PubPathsResult> = None;
        loop {
            match rx.try_recv() {
                Ok(PubPathsEvent::Log(log)) => {
                    self.pubpaths_logs.push(format_pubpaths_log(&log));
                    if self.pubpaths_logs.len() > 300 {
                        let drain = self.pubpaths_logs.len() - 300;
                        self.pubpaths_logs.drain(0..drain);
                    }
                }
                Ok(PubPathsEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.pubpaths_busy = false;
                    self.pubpaths_rx = None;
                    self.push_toast(ToastKind::Error, "Page.PubPaths.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.pubpaths_busy = false;
            self.pubpaths_rx = None;
            match result {
                Ok(report) => self.pubpaths_report = Some(report),
                Err(err) => {
                    self.pubpaths_report = None;
                    let key = pubpaths_error_key(err);
                    self.pubpaths_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.pubpaths_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_pubpaths_lookup(&mut self) {
        if self.pubpaths_busy {
            return;
        }
        let target = self.pubpaths_target.clone();
        let (tx, rx) = mpsc::channel();
        self.pubpaths_rx = Some(rx);
        self.pubpaths_busy = true;
        self.pubpaths_report = None;
        self.pubpaths_logs.clear();
        std::thread::spawn(move || {
            let result = pubpaths::lookup(&target, &tx);
            let _ = tx.send(PubPathsEvent::Finished(result));
        });
    }

    fn poll_tech(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.tech_rx.as_ref() else {
            return;
        };
        let mut finished: Option<TechResult> = None;
        loop {
            match rx.try_recv() {
                Ok(TechEvent::Log(log)) => {
                    self.tech_logs.push(format_tech_log(&log));
                    if self.tech_logs.len() > 300 {
                        let drain = self.tech_logs.len() - 300;
                        self.tech_logs.drain(0..drain);
                    }
                }
                Ok(TechEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.tech_busy = false;
                    self.tech_rx = None;
                    self.push_toast(ToastKind::Error, "Page.Tech.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.tech_busy = false;
            self.tech_rx = None;
            match result {
                Ok(report) => self.tech_report = Some(report),
                Err(err) => {
                    self.tech_report = None;
                    let key = tech_error_key(err);
                    self.tech_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.tech_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_tech_lookup(&mut self) {
        if self.tech_busy {
            return;
        }
        let target = self.tech_target.clone();
        let (tx, rx) = mpsc::channel();
        self.tech_rx = Some(rx);
        self.tech_busy = true;
        self.tech_report = None;
        self.tech_logs.clear();
        std::thread::spawn(move || {
            let result = tech::lookup(&target, &tx);
            let _ = tx.send(TechEvent::Finished(result));
        });
    }

    fn poll_geopath(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.geopath_rx.as_ref() else {
            return;
        };
        let mut finished: Option<GeoPathResult> = None;
        loop {
            match rx.try_recv() {
                Ok(GeoPathEvent::Log(log)) => {
                    self.geopath_logs.push(format_geopath_log(&log));
                    if self.geopath_logs.len() > 300 {
                        let drain = self.geopath_logs.len() - 300;
                        self.geopath_logs.drain(0..drain);
                    }
                }
                Ok(GeoPathEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.geopath_busy = false;
                    self.geopath_rx = None;
                    self.push_toast(ToastKind::Error, "Page.GeoPath.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.geopath_busy = false;
            self.geopath_rx = None;
            match result {
                Ok(report) => self.geopath_report = Some(report),
                Err(err) => {
                    self.geopath_report = None;
                    let key = geopath_error_key(err);
                    self.geopath_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.geopath_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_geopath_lookup(&mut self) {
        if self.geopath_busy {
            return;
        }
        let target = self.geopath_target.clone();
        let (tx, rx) = mpsc::channel();
        self.geopath_rx = Some(rx);
        self.geopath_busy = true;
        self.geopath_report = None;
        self.geopath_logs.clear();
        std::thread::spawn(move || {
            let result = geopath::lookup(&target, &tx);
            let _ = tx.send(GeoPathEvent::Finished(result));
        });
    }

    fn poll_mention(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.mention_rx.as_ref() else {
            return;
        };
        let mut finished: Option<MentionResult> = None;
        loop {
            match rx.try_recv() {
                Ok(MentionEvent::Log(log)) => {
                    self.mention_logs.push(format_mention_log(&log));
                    if self.mention_logs.len() > 300 {
                        let drain = self.mention_logs.len() - 300;
                        self.mention_logs.drain(0..drain);
                    }
                }
                Ok(MentionEvent::Finished(result)) => {
                    finished = Some(result);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.mention_busy = false;
                    self.mention_rx = None;
                    self.push_toast(ToastKind::Error, "Page.Mention.Error.Network");
                    ctx.request_repaint();
                    return;
                }
            }
        }
        if let Some(result) = finished {
            self.mention_busy = false;
            self.mention_rx = None;
            match result {
                Ok(report) => self.mention_report = Some(report),
                Err(err) => {
                    self.mention_report = None;
                    let key = mention_error_key(err);
                    self.mention_logs.push(t(key).to_string());
                    self.push_toast(ToastKind::Error, key);
                }
            }
        } else if self.mention_busy {
            ctx.request_repaint_after(Duration::from_millis(33));
        }
        ctx.request_repaint();
    }

    fn start_mention_lookup(&mut self) {
        if self.mention_busy {
            return;
        }
        let target = self.mention_target.clone();
        let (tx, rx) = mpsc::channel();
        self.mention_rx = Some(rx);
        self.mention_busy = true;
        self.mention_report = None;
        self.mention_logs.clear();
        std::thread::spawn(move || {
            let result = mention::lookup(&target, &tx);
            let _ = tx.send(MentionEvent::Finished(result));
        });
    }

}

impl eframe::App for TraceXApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        egui::Rgba::TRANSPARENT.to_array()
    }

    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if !self.dwm_ready {
            disable_system_round_corners(frame);
            self.dwm_ready = true;
        }
        self.poll_whois(ctx);
        self.poll_asn(ctx);
        self.poll_dns(ctx);
        self.poll_tls(ctx);
        self.poll_subdomain(ctx);
        self.poll_portscan(ctx);
        self.poll_traceroute(ctx);
        self.poll_pivot(ctx);
        self.poll_fingerprint(ctx);
        self.poll_gitid(ctx);
        self.poll_idpivot(ctx);
        self.poll_mail(ctx);
        self.poll_org(ctx);
        self.poll_docmeta(ctx);
        self.poll_pubpaths(ctx);
        self.poll_tech(ctx);
        self.poll_geopath(ctx);
        self.poll_mention(ctx);

        egui::CentralPanel::default()
            .frame(Frame::NONE)
            .show(ctx, |ui| {
                let full = ui.max_rect();
                let chrome = full.shrink(0.5);

                ui.painter().rect(
                    chrome,
                    CornerRadius::same(WINDOW_RADIUS),
                    BG,
                    Stroke::new(1.0_f32, BORDER),
                    StrokeKind::Inside,
                );

                let title_rect =
                    Rect::from_min_size(chrome.min, Vec2::new(chrome.width(), TITLE_BAR_H));
                self.title_bar(ui, ctx, title_rect);

                // Hairline under the title bar (same tone as window border).
                let y = chrome.min.y + TITLE_BAR_H;
                ui.painter().hline(
                    chrome.min.x..=chrome.max.x,
                    y,
                    Stroke::new(1.0_f32, BORDER),
                );

                let content =
                    Rect::from_min_max(Pos2::new(chrome.min.x, y + 1.0), chrome.max);
                match self.route {
                    Route::Home => self.draw_module_grid(ui, content),
                    Route::Whois => self.draw_whois_page(ui, content),
                    Route::Asn => self.draw_asn_page(ui, content),
                    Route::Dns => self.draw_dns_page(ui, content),
                    Route::Tls => self.draw_tls_page(ui, content),
                    Route::Subdomain => self.draw_subdomain_page(ui, content),
                    Route::PortScan => self.draw_portscan_page(ui, content),
                    Route::Traceroute => self.draw_traceroute_page(ui, content),
                    Route::Pivot => self.draw_pivot_page(ui, content),
                    Route::Fingerprint => self.draw_fingerprint_page(ui, content),
                    Route::GitId => self.draw_gitid_page(ui, content),
                    Route::IdPivot => self.draw_idpivot_page(ui, content),
                    Route::Mail => self.draw_mail_page(ui, content),
                    Route::Org => self.draw_org_page(ui, content),
                    Route::DocMeta => self.draw_docmeta_page(ui, content),
                    Route::PubPaths => self.draw_pubpaths_page(ui, content),
                    Route::Tech => self.draw_tech_page(ui, content),
                    Route::GeoPath => self.draw_geopath_page(ui, content),
                    Route::Mention => self.draw_mention_page(ui, content),
                }

                self.draw_toasts(ui, chrome);
            });
    }
}

impl TraceXApp {
    fn title_bar(&mut self, ui: &mut Ui, ctx: &egui::Context, rect: Rect) {
        let response = ui.interact(rect, ui.id().with("title_bar"), Sense::click_and_drag());

        if response.drag_started_by(egui::PointerButton::Primary) {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }

        let lights_y = rect.center().y;
        let mut x = rect.min.x + 14.0;
        let gap = 8.0;
        let size = 12.0;

        if traffic_light(ui, Pos2::new(x, lights_y), size, CLOSE, CLOSE_HOVER) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        x += size + gap;

        if traffic_light(ui, Pos2::new(x, lights_y), size, MIN, MIN_HOVER) {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }

        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            t("App.Title"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            TITLE,
        );
    }
}

impl TraceXApp {
    fn draw_module_grid(&mut self, ui: &mut Ui, content: Rect) {
        let inner = content.shrink2(Vec2::splat(GRID_MARGIN));
        if inner.width() <= 0.0 || inner.height() <= 0.0 {
            return;
        }

        let n = MODULES.len();
        if n == 0 {
            return;
        }

        // Choose column count that maximizes square cell size so the lattice
        // fills the pane instead of leaving a tall empty band.
        let mut best_cols = 1usize;
        let mut best_cell = 0.0_f32;
        for cols in 1..=n {
            let rows = n.div_ceil(cols);
            let cell_w =
                (inner.width() - GRID_GAP * (cols as f32 - 1.0)) / cols as f32;
            let cell_h =
                (inner.height() - GRID_GAP * (rows as f32 - 1.0)) / rows as f32;
            let cell = cell_w.min(cell_h);
            if cell > best_cell {
                best_cell = cell;
                best_cols = cols;
            }
        }
        let cols = best_cols;
        let cell = best_cell;
        if cell <= 0.0 {
            return;
        }

        for (index, module) in MODULES.iter().enumerate() {
            let col = index % cols;
            let row = index / cols;
            let x = inner.min.x + col as f32 * (cell + GRID_GAP);
            let y = inner.min.y + row as f32 * (cell + GRID_GAP);
            let rect = Rect::from_min_size(Pos2::new(x, y), Vec2::splat(cell));
            if self.draw_module_card(ui, rect, module, index) {
                self.route = module.route;
            }
        }
    }

    fn draw_module_card(
        &self,
        ui: &mut Ui,
        rect: Rect,
        module: &ModuleCard,
        index: usize,
    ) -> bool {
        let id = ui.id().with(("module_card", index));
        let response = ui.interact(rect, id, Sense::click());
        let fill = if response.hovered() {
            CARD_BG_HOVER
        } else {
            CARD_BG
        };

        // Sharp Swiss module: hairline frame, no soft radius.
        ui.painter().rect(
            rect,
            CornerRadius::ZERO,
            fill,
            Stroke::new(1.0_f32, BORDER),
            StrokeKind::Inside,
        );

        let inset = 12.0_f32;
        let icon_size = (rect.width() * 0.30).clamp(22.0, 40.0);
        let icon_rect = Rect::from_min_size(
            Pos2::new(rect.min.x + inset, rect.min.y + inset),
            Vec2::splat(icon_size),
        );
        if let Some(texture) = self.icon_texture(module.icon) {
            ui.painter().image(
                texture.id(),
                icon_rect,
                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                Color32::WHITE,
            );
        }

        // Title sits on the lower margin, left-aligned to the module inset.
        let label = t(module.title_key);
        ui.painter().text(
            Pos2::new(rect.min.x + inset, rect.max.y - inset),
            egui::Align2::LEFT_BOTTOM,
            label,
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        response.clicked()
    }

    fn draw_whois_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        // Page chrome: back control + title on one Swiss baseline row.
        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Whois.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.whois_target)
                    .hint_text(t("Page.Whois.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_whois_lookup();
                }

                let lookup_label = if self.whois_busy {
                    t("Page.Whois.LookingUp")
                } else {
                    t("Page.Whois.Lookup")
                };
                ui.add_enabled_ui(!self.whois_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_whois_lookup();
                    }
                });
            });


            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.whois_report.as_ref() {
                        draw_whois_report(ui, report);
                    }
                });
        });
    }

    fn draw_asn_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("asn_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Asn.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.asn_target)
                    .hint_text(t("Page.Asn.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_asn_lookup();
                }

                let lookup_label = if self.asn_busy {
                    t("Page.Asn.LookingUp")
                } else {
                    t("Page.Asn.Lookup")
                };
                ui.add_enabled_ui(!self.asn_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_asn_lookup();
                    }
                });
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.asn_report.as_ref() {
                        draw_asn_report(ui, report);
                    }
                });
        });
    }

    fn draw_dns_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("dns_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Dns.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "dns_export",
            self.dns_report.is_some() && !self.dns_busy,
        ) {
            self.export_dns_report();
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.dns_target)
                    .hint_text(t("Page.Dns.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_dns_lookup();
                }

                let lookup_label = if self.dns_busy {
                    t("Page.Dns.LookingUp")
                } else {
                    t("Page.Dns.Lookup")
                };
                ui.add_enabled_ui(!self.dns_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_dns_lookup();
                    }
                });
            });


            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.dns_report.as_ref() {
                        draw_dns_report(ui, report);
                    }
                });
        });
    }

    fn draw_tls_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("tls_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Tls.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.tls_target)
                    .hint_text(t("Page.Tls.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_tls_lookup();
                }

                let lookup_label = if self.tls_busy {
                    t("Page.Tls.LookingUp")
                } else {
                    t("Page.Tls.Lookup")
                };
                ui.add_enabled_ui(!self.tls_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_tls_lookup();
                    }
                });
            });


            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.tls_report.as_ref() {
                        draw_tls_report(ui, report);
                    }
                });
        });
    }

    fn draw_subdomain_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("subdomain_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Subdomain.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "subdomain_export",
            self.subdomain_report.is_some() && !self.subdomain_busy,
        ) {
            self.export_subdomain_report();
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.subdomain_target)
                    .hint_text(t("Page.Subdomain.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_subdomain_lookup();
                }

                let lookup_label = if self.subdomain_busy {
                    t("Page.Subdomain.LookingUp")
                } else {
                    t("Page.Subdomain.Lookup")
                };
                ui.add_enabled_ui(!self.subdomain_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_subdomain_lookup();
                    }
                });
            });


            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.subdomain_report.as_ref() {
                        draw_subdomain_report(ui, report);
                    }
                });
        });
    }

    fn apply_port_preset(&mut self, preset: PortPreset) {
        self.portscan_preset = preset;
        if let Some(ports) = portscan::preset_ports(preset) {
            self.portscan_ports = ports.to_string();
        }
    }

    fn draw_portscan_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("portscan_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.PortScan.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            // Host + Scan on one clean row — ports no longer compete for width.
            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.portscan_target)
                    .hint_text(t("Page.PortScan.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_portscan_lookup();
                }

                let lookup_label = if self.portscan_busy {
                    t("Page.PortScan.LookingUp")
                } else {
                    t("Page.PortScan.Lookup")
                };
                ui.add_enabled_ui(!self.portscan_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_portscan_lookup();
                    }
                });
            });

            ui.label(
                RichText::new(t("Page.PortScan.Section.Ports"))
                    .size(13.0)
                    .color(CARD_TEXT)
                    .strong(),
            );

            // Preset chips: profiles first, then a highlighted Custom control.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                for &(preset, key) in portscan::PORT_PRESETS {
                    if preset == PortPreset::Custom {
                        continue;
                    }
                    let selected = self.portscan_preset == preset;
                    let label = RichText::new(t(key)).size(12.0);
                    let btn = egui::Button::new(label).selected(selected);
                    if ui.add_sized([92.0, 28.0], btn).clicked() {
                        self.apply_port_preset(preset);
                    }
                }

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);

                let custom_selected = self.portscan_preset == PortPreset::Custom;
                let custom_label = RichText::new(t("Page.PortScan.Preset.Custom"))
                    .size(12.0)
                    .strong()
                    .color(if custom_selected { BG } else { PRESET_CUSTOM });
                let custom_btn = egui::Button::new(custom_label)
                    .fill(if custom_selected {
                        PRESET_CUSTOM
                    } else {
                        CARD_BG
                    })
                    .stroke(Stroke::new(1.5_f32, PRESET_CUSTOM));
                let custom_resp = ui
                    .add_sized([108.0, 28.0], custom_btn)
                    .on_hover_text(t("Page.PortScan.Preset.CustomHint"));
                if custom_resp.clicked() {
                    self.apply_port_preset(PortPreset::Custom);
                }
            });

            let port_count = portscan::parse_ports(&self.portscan_ports)
                .map(|p| p.len())
                .unwrap_or(0);
            ui.label(
                RichText::new(format!(
                    "{}: {}",
                    t("Page.PortScan.Field.PortCount"),
                    port_count
                ))
                .size(12.0)
                .color(TITLE),
            );

            if self.portscan_preset != PortPreset::Custom {
                ui.label(
                    RichText::new(t("Page.PortScan.PortsHint"))
                        .size(12.0)
                        .color(TITLE),
                );
            }

            let custom = self.portscan_preset == PortPreset::Custom;
            let ports_edit = TextEdit::multiline(&mut self.portscan_ports)
                .hint_text(t("Page.PortScan.PortsPlaceholder"))
                .font(FontId::new(13.0, FontFamily::Monospace))
                .desired_width(ui.available_width())
                .desired_rows(if custom { 4 } else { 2 })
                .margin(egui::Margin::symmetric(10, 8))
                .interactive(custom);
            let ports_response = ui.add(ports_edit);
            if ports_response.changed() {
                self.portscan_preset = PortPreset::Custom;
            }

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.portscan_report.as_ref() {
                        draw_portscan_report(ui, report);
                    }
                });
        });
    }

    fn icon_texture(&self, icon: ModuleIcon) -> Option<&TextureHandle> {
        match icon {
            ModuleIcon::Whois => Some(&self.icon_whois),
            ModuleIcon::Asn => Some(&self.icon_asn),
            ModuleIcon::Dns => Some(&self.icon_dns),
            ModuleIcon::Tls => Some(&self.icon_tls),
            ModuleIcon::Subdomain => Some(&self.icon_subdomain),
            ModuleIcon::PortScan => Some(&self.icon_portscan),
            ModuleIcon::Traceroute => Some(&self.icon_traceroute),
            ModuleIcon::Pivot => Some(&self.icon_pivot),
            ModuleIcon::Fingerprint => Some(&self.icon_fingerprint),
            ModuleIcon::GitId => Some(&self.icon_gitid),
            ModuleIcon::IdPivot => Some(&self.icon_idpivot),
            ModuleIcon::Mail => Some(&self.icon_mail),
            ModuleIcon::Org => Some(&self.icon_org),
            ModuleIcon::DocMeta => Some(&self.icon_docmeta),
            ModuleIcon::PubPaths => Some(&self.icon_pubpaths),
            ModuleIcon::Tech => Some(&self.icon_tech),
            ModuleIcon::GeoPath => Some(&self.icon_geopath),
            ModuleIcon::Mention => Some(&self.icon_mention),
        }
    }

    fn draw_pivot_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("pivot_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Pivot.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.pivot_target)
                    .hint_text(t("Page.Pivot.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_pivot_lookup();
                }

                let lookup_label = if self.pivot_busy {
                    t("Page.Pivot.LookingUp")
                } else {
                    t("Page.Pivot.Lookup")
                };
                ui.add_enabled_ui(!self.pivot_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_pivot_lookup();
                    }
                });
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.pivot_report.as_ref() {
                        draw_pivot_report(ui, report);
                    }
                });
        });
    }

    fn draw_fingerprint_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("fingerprint_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Fingerprint.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let edit = TextEdit::singleline(&mut self.fingerprint_target)
                    .hint_text(t("Page.Fingerprint.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_fingerprint_lookup();
                }

                let lookup_label = if self.fingerprint_busy {
                    t("Page.Fingerprint.LookingUp")
                } else {
                    t("Page.Fingerprint.Lookup")
                };
                ui.add_enabled_ui(!self.fingerprint_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_fingerprint_lookup();
                    }
                });
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.fingerprint_report.as_ref() {
                        draw_fingerprint_report(ui, report);
                    }
                });
        });
    }

    fn draw_gitid_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("gitid_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.GitId.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "gitid_export",
            self.gitid_report.is_some() && !self.gitid_busy,
        ) {
            if let Some(report) = self.gitid_report.as_ref() {
                match export_report_json("gitid", &report.target, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            // Two rows so controls stay compact in the fixed window.
            ui.horizontal(|ui| {
                let browse_w = 72.0_f32;
                let gap = 8.0_f32;
                let host_w = (ui.available_width() - browse_w - gap).max(120.0);
                let edit = TextEdit::singleline(&mut self.gitid_target)
                    .hint_text(t("Page.GitId.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);
                ui.add_enabled_ui(!self.gitid_busy, |ui| {
                    if ui
                        .add_sized(
                            [browse_w, 32.0],
                            egui::Button::new(RichText::new(t("Action.Browse")).size(13.0)),
                        )
                        .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new().pick_folder() {
                            self.gitid_target = path.display().to_string();
                        }
                    }
                });
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_gitid_lookup();
                }
            });

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let limit_w = 120.0_f32;
                let limit_edit = TextEdit::singleline(&mut self.gitid_limit)
                    .hint_text(t("Page.GitId.LimitPlaceholder"))
                    .font(FontId::new(13.0, FontFamily::Name("Inter".into())))
                    .desired_width(limit_w)
                    .margin(egui::Margin::symmetric(8, 8));
                ui.add_sized([limit_w, 32.0], limit_edit);

                let lookup_label = if self.gitid_busy {
                    t("Page.GitId.LookingUp")
                } else {
                    t("Page.GitId.Lookup")
                };
                ui.add_enabled_ui(!self.gitid_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_gitid_lookup();
                    }
                });
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("gitid_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.gitid_busy)
                .show(ui, |ui| {
                    let show_log_open = self.gitid_busy || self.gitid_report.is_none();
                    egui::CollapsingHeader::new(
                        RichText::new(t("Page.GitId.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT),
                    )
                    .default_open(show_log_open)
                    .show(ui, |ui| {
                        let log_h = if self.gitid_busy { 140.0 } else { 96.0 };
                        egui::Frame::NONE
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(8, 8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("gitid_log_inner")
                                    .auto_shrink([false, false])
                                    .max_height(log_h)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.gitid_logs.is_empty() {
                                            ui.label(
                                                RichText::new(t("Page.GitId.Log.Empty"))
                                                    .size(12.0)
                                                    .color(TITLE),
                                            );
                                        } else {
                                            for line in &self.gitid_logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .size(12.0)
                                                        .family(FontFamily::Monospace)
                                                        .color(CARD_TEXT),
                                                );
                                            }
                                        }
                                    });
                            });
                    });

                    if let Some(report) = self.gitid_report.as_ref() {
                        ui.add_space(10.0);
                        draw_gitid_report(ui, report);
                    } else if self.gitid_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.GitId.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }

    fn draw_idpivot_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("idpivot_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.IdPivot.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "idpivot_export",
            self.idpivot_report.is_some() && !self.idpivot_busy,
        ) {
            if let Some(report) = self.idpivot_report.as_ref() {
                match export_report_json("idpivot", &report.query, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            // Two rows so controls stay inside the fixed window.
            ui.horizontal(|ui| {
                let host_w = ui.available_width().max(120.0);
                let edit = TextEdit::singleline(&mut self.idpivot_target)
                    .hint_text(t("Page.IdPivot.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_idpivot_lookup();
                }
            });

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let limit_w = 120.0_f32;
                let limit_edit = TextEdit::singleline(&mut self.idpivot_limit)
                    .hint_text(t("Page.IdPivot.LimitPlaceholder"))
                    .font(FontId::new(13.0, FontFamily::Name("Inter".into())))
                    .desired_width(limit_w)
                    .margin(egui::Margin::symmetric(8, 8));
                ui.add_sized([limit_w, 32.0], limit_edit);

                let lookup_label = if self.idpivot_busy {
                    t("Page.IdPivot.LookingUp")
                } else {
                    t("Page.IdPivot.Lookup")
                };
                ui.add_enabled_ui(!self.idpivot_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_idpivot_lookup();
                    }
                });
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("idpivot_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.idpivot_busy)
                .show(ui, |ui| {
                    let show_log_open = self.idpivot_busy || self.idpivot_report.is_none();
                    egui::CollapsingHeader::new(
                        RichText::new(t("Page.IdPivot.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT),
                    )
                    .default_open(show_log_open)
                    .show(ui, |ui| {
                        let log_h = if self.idpivot_busy { 140.0 } else { 96.0 };
                        egui::Frame::NONE
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(8, 8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("idpivot_log_inner")
                                    .auto_shrink([false, false])
                                    .max_height(log_h)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.idpivot_logs.is_empty() {
                                            ui.label(
                                                RichText::new(t("Page.IdPivot.Log.Empty"))
                                                    .size(12.0)
                                                    .color(TITLE),
                                            );
                                        } else {
                                            for line in &self.idpivot_logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .size(12.0)
                                                        .family(FontFamily::Monospace)
                                                        .color(CARD_TEXT),
                                                );
                                            }
                                        }
                                    });
                            });
                    });

                    if let Some(report) = self.idpivot_report.as_ref() {
                        ui.add_space(10.0);
                        draw_idpivot_report(ui, report);
                    } else if self.idpivot_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.IdPivot.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }

    fn draw_mail_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("mail_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Mail.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "mail_export",
            self.mail_report.is_some() && !self.mail_busy,
        ) {
            if let Some(report) = self.mail_report.as_ref() {
                match export_report_json("mail", &report.target, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let gap = 8.0_f32;
                let host_w = (ui.available_width() - analyze_w - gap).max(120.0);
                let edit = TextEdit::singleline(&mut self.mail_target)
                    .hint_text(t("Page.Mail.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);

                let lookup_label = if self.mail_busy {
                    t("Page.Mail.LookingUp")
                } else {
                    t("Page.Mail.Lookup")
                };
                ui.add_enabled_ui(!self.mail_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_mail_lookup();
                    }
                });
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_mail_lookup();
                }
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("mail_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.mail_busy)
                .show(ui, |ui| {
                    let show_log_open = self.mail_busy || self.mail_report.is_none();
                    ui.label(
                        RichText::new(t("Page.Mail.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT)
                            .strong(),
                    );
                    ui.add_space(4.0);
                    egui::CollapsingHeader::new("")
                        .id_salt("mail_log_collapse")
                        .default_open(show_log_open)
                        .show_background(false)
                        .show(ui, |ui| {
                            let log_h = if self.mail_busy { 140.0 } else { 96.0 };
                            egui::Frame::NONE
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .inner_margin(egui::Margin::symmetric(8, 8))
                                .show(ui, |ui| {
                                    ScrollArea::vertical()
                                        .id_salt("mail_log_inner")
                                        .auto_shrink([false, false])
                                        .max_height(log_h)
                                        .stick_to_bottom(true)
                                        .show(ui, |ui| {
                                            if self.mail_logs.is_empty() {
                                                ui.label(
                                                    RichText::new(t("Page.Mail.Log.Empty"))
                                                        .size(12.0)
                                                        .color(TITLE),
                                                );
                                            } else {
                                                for line in &self.mail_logs {
                                                    ui.label(
                                                        RichText::new(line)
                                                            .size(12.0)
                                                            .family(FontFamily::Monospace)
                                                            .color(CARD_TEXT),
                                                    );
                                                }
                                            }
                                        });
                                });
                        });

                    if let Some(report) = self.mail_report.as_ref() {
                        ui.add_space(10.0);
                        draw_mail_report(ui, report);
                    } else if self.mail_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.Mail.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }

    fn draw_org_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("org_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Org.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "org_export",
            self.org_report.is_some() && !self.org_busy,
        ) {
            if let Some(report) = self.org_report.as_ref() {
                match export_report_json("org", &report.query, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let gap = 8.0_f32;
                let host_w = (ui.available_width() - analyze_w - gap).max(120.0);
                let edit = TextEdit::singleline(&mut self.org_target)
                    .hint_text(t("Page.Org.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);

                let lookup_label = if self.org_busy {
                    t("Page.Org.LookingUp")
                } else {
                    t("Page.Org.Lookup")
                };
                ui.add_enabled_ui(!self.org_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_org_lookup();
                    }
                });
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_org_lookup();
                }
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("org_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.org_busy)
                .show(ui, |ui| {
                    let show_log_open = self.org_busy || self.org_report.is_none();
                    egui::CollapsingHeader::new(
                        RichText::new(t("Page.Org.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT),
                    )
                    .default_open(show_log_open)
                    .show(ui, |ui| {
                        let log_h = if self.org_busy { 140.0 } else { 96.0 };
                        egui::Frame::NONE
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(8, 8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("org_log_inner")
                                    .auto_shrink([false, false])
                                    .max_height(log_h)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.org_logs.is_empty() {
                                            ui.label(
                                                RichText::new(t("Page.Org.Log.Empty"))
                                                    .size(12.0)
                                                    .color(TITLE),
                                            );
                                        } else {
                                            for line in &self.org_logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .size(12.0)
                                                        .family(FontFamily::Monospace)
                                                        .color(CARD_TEXT),
                                                );
                                            }
                                        }
                                    });
                            });
                    });

                    if let Some(report) = self.org_report.as_ref() {
                        ui.add_space(10.0);
                        draw_org_report(ui, report);
                    } else if self.org_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.Org.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }


    fn draw_pubpaths_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("pubpaths_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.PubPaths.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "pubpaths_export",
            self.pubpaths_report.is_some() && !self.pubpaths_busy,
        ) {
            if let Some(report) = self.pubpaths_report.as_ref() {
                match export_report_json("pubpaths", &report.target, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let gap = 8.0_f32;
                let host_w = (ui.available_width() - analyze_w - gap).max(120.0);
                let edit = TextEdit::singleline(&mut self.pubpaths_target)
                    .hint_text(t("Page.PubPaths.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);

                let lookup_label = if self.pubpaths_busy {
                    t("Page.PubPaths.LookingUp")
                } else {
                    t("Page.PubPaths.Lookup")
                };
                ui.add_enabled_ui(!self.pubpaths_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_pubpaths_lookup();
                    }
                });
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_pubpaths_lookup();
                }
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("pubpaths_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.pubpaths_busy)
                .show(ui, |ui| {
                    let show_log_open = self.pubpaths_busy || self.pubpaths_report.is_none();
                    egui::CollapsingHeader::new(
                        RichText::new(t("Page.PubPaths.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT),
                    )
                    .default_open(show_log_open)
                    .show(ui, |ui| {
                        let log_h = if self.pubpaths_busy { 140.0 } else { 96.0 };
                        egui::Frame::NONE
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(8, 8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("pubpaths_log_inner")
                                    .auto_shrink([false, false])
                                    .max_height(log_h)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.pubpaths_logs.is_empty() {
                                            ui.label(
                                                RichText::new(t("Page.PubPaths.Log.Empty"))
                                                    .size(12.0)
                                                    .color(TITLE),
                                            );
                                        } else {
                                            for line in &self.pubpaths_logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .size(12.0)
                                                        .family(FontFamily::Monospace)
                                                        .color(CARD_TEXT),
                                                );
                                            }
                                        }
                                    });
                            });
                    });

                    if let Some(report) = self.pubpaths_report.as_ref() {
                        ui.add_space(10.0);
                        draw_pubpaths_report(ui, report);
                    } else if self.pubpaths_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.PubPaths.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }


    fn draw_mention_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("mention_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Mention.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "mention_export",
            self.mention_report.is_some() && !self.mention_busy,
        ) {
            if let Some(report) = self.mention_report.as_ref() {
                match export_report_json("mention", &report.query, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let gap = 8.0_f32;
                let host_w = (ui.available_width() - analyze_w - gap).max(120.0);
                let edit = TextEdit::singleline(&mut self.mention_target)
                    .hint_text(t("Page.Mention.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);

                let lookup_label = if self.mention_busy {
                    t("Page.Mention.LookingUp")
                } else {
                    t("Page.Mention.Lookup")
                };
                ui.add_enabled_ui(!self.mention_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_mention_lookup();
                    }
                });
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_mention_lookup();
                }
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("mention_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.mention_busy)
                .show(ui, |ui| {
                    let show_log_open = self.mention_busy || self.mention_report.is_none();
                    egui::CollapsingHeader::new(
                        RichText::new(t("Page.Mention.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT),
                    )
                    .default_open(show_log_open)
                    .show(ui, |ui| {
                        let log_h = if self.mention_busy { 140.0 } else { 96.0 };
                        egui::Frame::NONE
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(8, 8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("mention_log_inner")
                                    .auto_shrink([false, false])
                                    .max_height(log_h)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.mention_logs.is_empty() {
                                            ui.label(
                                                RichText::new(t("Page.Mention.Log.Empty"))
                                                    .size(12.0)
                                                    .color(TITLE),
                                            );
                                        } else {
                                            for line in &self.mention_logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .size(12.0)
                                                        .family(FontFamily::Monospace)
                                                        .color(CARD_TEXT),
                                                );
                                            }
                                        }
                                    });
                            });
                    });

                    if let Some(report) = self.mention_report.as_ref() {
                        ui.add_space(10.0);
                        draw_mention_report(ui, report);
                    } else if self.mention_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.Mention.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }

    fn draw_geopath_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("geopath_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.GeoPath.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "geopath_export",
            self.geopath_report.is_some() && !self.geopath_busy,
        ) {
            if let Some(report) = self.geopath_report.as_ref() {
                match export_report_json("geopath", &report.host, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let gap = 8.0_f32;
                let host_w = (ui.available_width() - analyze_w - gap).max(120.0);
                let edit = TextEdit::singleline(&mut self.geopath_target)
                    .hint_text(t("Page.GeoPath.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);

                let lookup_label = if self.geopath_busy {
                    t("Page.GeoPath.LookingUp")
                } else {
                    t("Page.GeoPath.Lookup")
                };
                ui.add_enabled_ui(!self.geopath_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_geopath_lookup();
                    }
                });
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_geopath_lookup();
                }
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("geopath_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.geopath_busy)
                .show(ui, |ui| {
                    let show_log_open = self.geopath_busy || self.geopath_report.is_none();
                    egui::CollapsingHeader::new(
                        RichText::new(t("Page.GeoPath.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT),
                    )
                    .default_open(show_log_open)
                    .show(ui, |ui| {
                        let log_h = if self.geopath_busy { 140.0 } else { 96.0 };
                        egui::Frame::NONE
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(8, 8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("geopath_log_inner")
                                    .auto_shrink([false, false])
                                    .max_height(log_h)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.geopath_logs.is_empty() {
                                            ui.label(
                                                RichText::new(t("Page.GeoPath.Log.Empty"))
                                                    .size(12.0)
                                                    .color(TITLE),
                                            );
                                        } else {
                                            for line in &self.geopath_logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .size(12.0)
                                                        .family(FontFamily::Monospace)
                                                        .color(CARD_TEXT),
                                                );
                                            }
                                        }
                                    });
                            });
                    });

                    if let Some(report) = self.geopath_report.as_ref() {
                        ui.add_space(10.0);
                        draw_geopath_report(ui, report);
                    } else if self.geopath_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.GeoPath.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }

    fn draw_tech_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("tech_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Tech.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "tech_export",
            self.tech_report.is_some() && !self.tech_busy,
        ) {
            if let Some(report) = self.tech_report.as_ref() {
                match export_report_json("tech", &report.target, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let gap = 8.0_f32;
                let host_w = (ui.available_width() - analyze_w - gap).max(120.0);
                let edit = TextEdit::singleline(&mut self.tech_target)
                    .hint_text(t("Page.Tech.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);

                let lookup_label = if self.tech_busy {
                    t("Page.Tech.LookingUp")
                } else {
                    t("Page.Tech.Lookup")
                };
                ui.add_enabled_ui(!self.tech_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_tech_lookup();
                    }
                });
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_tech_lookup();
                }
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("tech_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.tech_busy)
                .show(ui, |ui| {
                    let show_log_open = self.tech_busy || self.tech_report.is_none();
                    egui::CollapsingHeader::new(
                        RichText::new(t("Page.Tech.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT),
                    )
                    .default_open(show_log_open)
                    .show(ui, |ui| {
                        let log_h = if self.tech_busy { 140.0 } else { 96.0 };
                        egui::Frame::NONE
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(8, 8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("tech_log_inner")
                                    .auto_shrink([false, false])
                                    .max_height(log_h)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.tech_logs.is_empty() {
                                            ui.label(
                                                RichText::new(t("Page.Tech.Log.Empty"))
                                                    .size(12.0)
                                                    .color(TITLE),
                                            );
                                        } else {
                                            for line in &self.tech_logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .size(12.0)
                                                        .family(FontFamily::Monospace)
                                                        .color(CARD_TEXT),
                                                );
                                            }
                                        }
                                    });
                            });
                    });

                    if let Some(report) = self.tech_report.as_ref() {
                        ui.add_space(10.0);
                        draw_tech_report(ui, report);
                    } else if self.tech_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.Tech.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }

    fn draw_docmeta_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("docmeta_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.DocMeta.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        if header_export_clicked(
            ui,
            header,
            "docmeta_export",
            self.docmeta_report.is_some() && !self.docmeta_busy,
        ) {
            if let Some(report) = self.docmeta_report.as_ref() {
                match export_report_json("docmeta", &report.target, report) {
                    ExportOutcome::Saved => self.push_toast(ToastKind::Success, "Export.Saved"),
                    ExportOutcome::Failed => self.push_toast(ToastKind::Error, "Export.Failed"),
                    ExportOutcome::Canceled => {}
                }
            }
        }

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let analyze_w = 96.0_f32;
                let gap = 8.0_f32;
                let host_w = (ui.available_width() - analyze_w - gap).max(120.0);
                let edit = TextEdit::singleline(&mut self.docmeta_target)
                    .hint_text(t("Page.DocMeta.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add_sized([host_w, 32.0], edit);

                let lookup_label = if self.docmeta_busy {
                    t("Page.DocMeta.LookingUp")
                } else {
                    t("Page.DocMeta.Lookup")
                };
                ui.add_enabled_ui(!self.docmeta_busy, |ui| {
                    if ui
                        .add_sized(
                            [analyze_w, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_docmeta_lookup();
                    }
                });
                if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    self.start_docmeta_lookup();
                }
            });

            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .id_salt("docmeta_scroll")
                .auto_shrink([false, false])
                .max_height(output_h)
                .stick_to_bottom(self.docmeta_busy)
                .show(ui, |ui| {
                    let show_log_open = self.docmeta_busy || self.docmeta_report.is_none();
                    egui::CollapsingHeader::new(
                        RichText::new(t("Page.DocMeta.Section.Log"))
                            .size(13.0)
                            .color(CARD_TEXT),
                    )
                    .default_open(show_log_open)
                    .show(ui, |ui| {
                        let log_h = if self.docmeta_busy { 140.0 } else { 96.0 };
                        egui::Frame::NONE
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .inner_margin(egui::Margin::symmetric(8, 8))
                            .show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("docmeta_log_inner")
                                    .auto_shrink([false, false])
                                    .max_height(log_h)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.docmeta_logs.is_empty() {
                                            ui.label(
                                                RichText::new(t("Page.DocMeta.Log.Empty"))
                                                    .size(12.0)
                                                    .color(TITLE),
                                            );
                                        } else {
                                            for line in &self.docmeta_logs {
                                                ui.label(
                                                    RichText::new(line)
                                                        .size(12.0)
                                                        .family(FontFamily::Monospace)
                                                        .color(CARD_TEXT),
                                                );
                                            }
                                        }
                                    });
                            });
                    });

                    if let Some(report) = self.docmeta_report.as_ref() {
                        ui.add_space(10.0);
                        draw_docmeta_report(ui, report);
                    } else if self.docmeta_busy {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(t("Page.DocMeta.LookingUp"))
                                .size(12.0)
                                .color(TITLE),
                        );
                    }
                });
        });
    }

    fn draw_traceroute_page(&mut self, ui: &mut Ui, content: Rect) {
        let page = content.shrink2(Vec2::splat(GRID_MARGIN));
        if page.width() <= 0.0 || page.height() <= 0.0 {
            return;
        }

        let header_h = 28.0_f32;
        let header = Rect::from_min_size(page.min, Vec2::new(page.width(), header_h));

        let back_rect = Rect::from_min_size(header.min, Vec2::new(72.0, header_h));
        let back = ui.interact(back_rect, ui.id().with("traceroute_nav_back"), Sense::click());
        let back_color = if back.hovered() { CARD_TEXT } else { TITLE };
        ui.painter().text(
            Pos2::new(back_rect.min.x, back_rect.center().y),
            egui::Align2::LEFT_CENTER,
            t("Nav.Back"),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            back_color,
        );
        if back.clicked() {
            self.route = Route::Home;
        }

        ui.painter().text(
            Pos2::new(header.center().x, header.center().y),
            egui::Align2::CENTER_CENTER,
            t("Page.Traceroute.Title"),
            FontId::new(15.0, FontFamily::Name("Inter".into())),
            CARD_TEXT,
        );

        let rule_y = header.max.y + 10.0;
        ui.painter().hline(
            page.min.x..=page.max.x,
            rule_y,
            Stroke::new(1.0_f32, BORDER),
        );

        let body = Rect::from_min_max(Pos2::new(page.min.x, rule_y + 12.0), page.max);
        ui.allocate_new_ui(egui::UiBuilder::new().max_rect(body), |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

            ui.horizontal(|ui| {
                let host_w = (ui.available_width() - 108.0) * 0.72;
                let edit = TextEdit::singleline(&mut self.traceroute_target)
                    .hint_text(t("Page.Traceroute.TargetPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(host_w)
                    .margin(egui::Margin::symmetric(10, 8));
                let response = ui.add(edit);

                let hops_edit = TextEdit::singleline(&mut self.traceroute_max_hops)
                    .hint_text(t("Page.Traceroute.MaxHopsPlaceholder"))
                    .font(FontId::new(14.0, FontFamily::Name("Inter".into())))
                    .desired_width(ui.available_width() - 108.0)
                    .margin(egui::Margin::symmetric(10, 8));
                let hops_response = ui.add(hops_edit);

                if (response.lost_focus() || hops_response.lost_focus())
                    && ui.input(|i| i.key_pressed(Key::Enter))
                {
                    self.start_traceroute_lookup();
                }

                let lookup_label = if self.traceroute_busy {
                    t("Page.Traceroute.LookingUp")
                } else {
                    t("Page.Traceroute.Lookup")
                };
                ui.add_enabled_ui(!self.traceroute_busy, |ui| {
                    if ui
                        .add_sized(
                            [96.0, 32.0],
                            egui::Button::new(RichText::new(lookup_label).size(13.0)),
                        )
                        .clicked()
                    {
                        self.start_traceroute_lookup();
                    }
                });
            });


            let output_h = (ui.available_height() - 4.0).max(120.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .max_height(output_h)
                .show(ui, |ui| {
                    if let Some(report) = self.traceroute_report.as_ref() {
                        draw_traceroute_report(ui, report);
                    }
                });
        });
    }

}

enum ExportOutcome {
    Saved,
    Failed,
    Canceled,
}

fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    let u = 1.0 - t;
    1.0 - u * u * u
}

fn ease_in_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    t * t * t
}

fn with_alpha(color: Color32, alpha: f32) -> Color32 {
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a)
}

/// Returns (slide_x to the right, opacity). Slide is 0 at rest.
fn toast_motion(toast: &Toast, width: f32) -> (f32, f32) {
    let travel = width + 28.0;
    if let Some(left) = toast.leaving_at {
        let t = left.elapsed().as_secs_f32() / TOAST_EXIT.as_secs_f32();
        let e = ease_in_cubic(t);
        return (travel * e, 1.0 - e);
    }

    let age = toast.created.elapsed();
    if age < TOAST_ENTER {
        let t = age.as_secs_f32() / TOAST_ENTER.as_secs_f32();
        let e = ease_out_cubic(t);
        (travel * (1.0 - e), e)
    } else {
        (0.0, 1.0)
    }
}


fn sanitize_filename_stem(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "target".into()
    } else {
        trimmed.to_string()
    }
}

fn export_report_json<T: serde::Serialize>(
    kind: &str,
    target: &str,
    report: &T,
) -> ExportOutcome {
    let default_name = format!("tracex-{kind}-{}.json", sanitize_filename_stem(target));
    let Some(path) = rfd::FileDialog::new()
        .set_title(t("Action.Export"))
        .set_file_name(&default_name)
        .add_filter("JSON", &["json"])
        .save_file()
    else {
        return ExportOutcome::Canceled;
    };

    let Ok(bytes) = serde_json::to_vec_pretty(report) else {
        return ExportOutcome::Failed;
    };
    match std::fs::write(&path, bytes) {
        Ok(()) => ExportOutcome::Saved,
        Err(_) => ExportOutcome::Failed,
    }
}

fn load_png_texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> TextureHandle {
    let image = image::load_from_memory(bytes)
        .expect("module icon PNG must decode")
        .to_rgba8();
    let size = [image.width() as usize, image.height() as usize];
    let color_image = ColorImage::from_rgba_unmultiplied(size, image.as_raw());
    ctx.load_texture(name, color_image, TextureOptions::LINEAR)
}

fn traffic_light(ui: &mut Ui, center: Pos2, size: f32, color: Color32, hover: Color32) -> bool {
    let rect = Rect::from_center_size(center, Vec2::splat(size));
    let id = ui.id().with(("traffic", center.x as i32, center.y as i32));
    let response = ui.interact(rect, id, Sense::click());
    let fill = if response.hovered() { hover } else { color };
    ui.painter().circle_filled(center, size * 0.5, fill);
    response.clicked()
}

fn play_open_click() {
    #[cfg(windows)]
    {
        use windows::core::PCSTR;
        use windows::Win32::Media::Audio::{PlaySoundA, SND_ASYNC, SND_MEMORY, SND_NODEFAULT};

        // Static so SND_ASYNC can finish after this function returns.
        const CLICK: &[u8] = include_bytes!("../assets/sounds/open_click.wav");
        unsafe {
            let _ = PlaySoundA(
                PCSTR(CLICK.as_ptr()),
                None,
                SND_ASYNC | SND_MEMORY | SND_NODEFAULT,
            );
        }
    }
}

/// Win11 applies its own DWM round corners to undecorated windows by default.
/// That outer curve stacks on our painted radius — disable it.
fn disable_system_round_corners(frame: &eframe::Frame) {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::Graphics::Dwm::{
            DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND,
        };

        let Ok(handle) = frame.window_handle() else {
            return;
        };
        let RawWindowHandle::Win32(win) = handle.as_raw() else {
            return;
        };
        let hwnd = HWND(win.hwnd.get() as *mut _);

        unsafe {
            let preference = DWMWCP_DONOTROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                &preference as *const _ as *const _,
                std::mem::size_of_val(&preference) as u32,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = frame;
    }
}

fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "Inter".to_owned(),
        FontData::from_static(include_bytes!("../assets/fonts/Inter-Medium.ttf")).into(),
    );
    fonts.font_data.insert(
        "InterRegular".to_owned(),
        FontData::from_static(include_bytes!("../assets/fonts/Inter-Regular.ttf")).into(),
    );

    // Inter lacks CJK / many symbols — egui renders missing glyphs as '?'.
    let mut fallbacks = Vec::new();
    for (name, path) in [
        ("SegoeUI", r"C:\Windows\Fonts\segoeui.ttf"),
        ("SegoeUISymbol", r"C:\Windows\Fonts\seguisym.ttf"),
        ("MicrosoftYaHei", r"C:\Windows\Fonts\msyh.ttc"),
    ] {
        if let Some(loaded) = load_system_font(&mut fonts, name, path, 0) {
            fallbacks.push(loaded);
        }
    }

    let inter = FontFamily::Name("Inter".into());
    for family in [
        inter,
        FontFamily::Proportional,
        FontFamily::Monospace,
    ] {
        let slot = fonts.families.entry(family).or_default();
        slot.insert(0, "Inter".to_owned());
        if !slot.iter().any(|n| n == "InterRegular") {
            slot.push("InterRegular".to_owned());
        }
        for name in &fallbacks {
            if !slot.iter().any(|n| n == name) {
                slot.push(name.clone());
            }
        }
    }

    ctx.set_fonts(fonts);
}

fn load_system_font(
    fonts: &mut FontDefinitions,
    name: &str,
    path: &str,
    index: u32,
) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let mut data = FontData::from_owned(bytes);
    data.index = index;
    fonts.font_data.insert(name.to_owned(), data.into());
    Some(name.to_owned())
}

fn configure_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals.dark_mode = true;
    style.visuals.panel_fill = Color32::TRANSPARENT;
    style.visuals.window_fill = Color32::TRANSPARENT;
    style.visuals.override_text_color = Some(Color32::from_rgb(0xF2, 0xF3, 0xF5));
    style.visuals.extreme_bg_color = Color32::from_rgb(0x14, 0x15, 0x17);
    style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(0x1C, 0x1D, 0x20);
    style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x26, 0x27, 0x2B);
    style.visuals.widgets.active.bg_fill = Color32::from_rgb(0x2A, 0x2B, 0x30);
    style.visuals.selection.bg_fill = Color32::from_rgb(0x2F, 0x36, 0x45);
    style.visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TITLE);
    style.visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, CARD_TEXT);
    style.visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, CARD_TEXT);
    ctx.set_style(style);
}

fn asn_error_key(err: AsnError) -> &'static str {
    match err {
        AsnError::EmptyTarget => "Page.Asn.Error.EmptyTarget",
        AsnError::InvalidTarget => "Page.Asn.Error.InvalidTarget",
        AsnError::Resolve => "Page.Asn.Error.Resolve",
        AsnError::Network => "Page.Asn.Error.Network",
        AsnError::NoData => "Page.Asn.Error.NoData",
    }
}

fn gitid_error_key(err: GitIdError) -> &'static str {
    match err {
        GitIdError::EmptyTarget => "Page.GitId.Error.EmptyTarget",
        GitIdError::InvalidTarget => "Page.GitId.Error.InvalidTarget",
        GitIdError::InvalidLimit => "Page.GitId.Error.InvalidLimit",
        GitIdError::LocalGit => "Page.GitId.Error.LocalGit",
        GitIdError::Network => "Page.GitId.Error.Network",
        GitIdError::RateLimited => "Page.GitId.Error.RateLimited",
        GitIdError::NoData => "Page.GitId.Error.NoData",
    }
}

fn format_gitid_log(log: &GitIdLog) -> String {
    match log {
        GitIdLog::DetectLocal => t("Page.GitId.Log.DetectLocal").to_string(),
        GitIdLog::DetectRemote { repo } => {
            format!("{} {}", t("Page.GitId.Log.DetectRemote"), repo)
        }
        GitIdLog::ReadingLocal => t("Page.GitId.Log.ReadingLocal").to_string(),
        GitIdLog::LocalParsed { count } => {
            format!("{} ({count})", t("Page.GitId.Log.LocalParsed"))
        }
        GitIdLog::FetchStart { max } => {
            format!("{} (0/{max})", t("Page.GitId.Log.FetchStart"))
        }
        GitIdLog::FetchPage { page, have, max } => {
            format!(
                "{} #{page} — {have}/{max}",
                t("Page.GitId.Log.FetchPage")
            )
        }
        GitIdLog::FetchDone { count } => {
            format!("{} ({count})", t("Page.GitId.Log.FetchDone"))
        }
        GitIdLog::FetchTruncated { count } => {
            format!("{} ({count})", t("Page.GitId.Log.FetchTruncated"))
        }
        GitIdLog::TzFromPayload { found } => {
            format!("{} ({found})", t("Page.GitId.Log.TzFromPayload"))
        }
        GitIdLog::TzSampling { sample } => {
            format!("{} ({sample})", t("Page.GitId.Log.TzSampling"))
        }
        GitIdLog::Analyzing => t("Page.GitId.Log.Analyzing").to_string(),
        GitIdLog::Complete { count } => {
            format!("{} ({count})", t("Page.GitId.Log.Complete"))
        }
    }
}

fn idpivot_error_key(err: IdPivotError) -> &'static str {
    match err {
        IdPivotError::EmptyTarget => "Page.IdPivot.Error.EmptyTarget",
        IdPivotError::InvalidTarget => "Page.IdPivot.Error.InvalidTarget",
        IdPivotError::InvalidLimit => "Page.IdPivot.Error.InvalidLimit",
        IdPivotError::Network => "Page.IdPivot.Error.Network",
        IdPivotError::RateLimited => "Page.IdPivot.Error.RateLimited",
        IdPivotError::NoData => "Page.IdPivot.Error.NoData",
    }
}

fn format_idpivot_log(log: &IdPivotLog) -> String {
    match log {
        IdPivotLog::Classified { kind_key } => {
            format!("{} {}", t("Page.IdPivot.Log.Classified"), t(kind_key))
        }
        IdPivotLog::SearchingCommits => t("Page.IdPivot.Log.SearchingCommits").to_string(),
        IdPivotLog::CommitPage { page, have, max } => {
            format!(
                "{} #{page} — {have}/{max}",
                t("Page.IdPivot.Log.CommitPage")
            )
        }
        IdPivotLog::CommitDone { count } => {
            format!("{} ({count})", t("Page.IdPivot.Log.CommitDone"))
        }
        IdPivotLog::CommitTruncated { count } => {
            format!("{} ({count})", t("Page.IdPivot.Log.CommitTruncated"))
        }
        IdPivotLog::ResolvingUser { login } => {
            format!("{} {login}", t("Page.IdPivot.Log.ResolvingUser"))
        }
        IdPivotLog::UserFound { login } => {
            format!("{} {login}", t("Page.IdPivot.Log.UserFound"))
        }
        IdPivotLog::UserMissing { login } => {
            format!("{} {login}", t("Page.IdPivot.Log.UserMissing"))
        }
        IdPivotLog::FetchingRepos { login } => {
            format!("{} {login}", t("Page.IdPivot.Log.FetchingRepos"))
        }
        IdPivotLog::FetchingOrgs { login } => {
            format!("{} {login}", t("Page.IdPivot.Log.FetchingOrgs"))
        }
        IdPivotLog::Analyzing => t("Page.IdPivot.Log.Analyzing").to_string(),
        IdPivotLog::Complete {
            accounts,
            repos,
            orgs,
        } => format!(
            "{} ({accounts}/{repos}/{orgs})",
            t("Page.IdPivot.Log.Complete")
        ),
    }
}

fn mail_error_key(err: MailError) -> &'static str {
    match err {
        MailError::EmptyTarget => "Page.Mail.Error.EmptyTarget",
        MailError::InvalidTarget => "Page.Mail.Error.InvalidTarget",
        MailError::Network => "Page.Mail.Error.Network",
        MailError::NoData => "Page.Mail.Error.NoData",
    }
}

fn org_error_key(err: OrgError) -> &'static str {
    match err {
        OrgError::EmptyTarget => "Page.Org.Error.EmptyTarget",
        OrgError::InvalidTarget => "Page.Org.Error.InvalidTarget",
        OrgError::Network => "Page.Org.Error.Network",
        OrgError::RateLimited => "Page.Org.Error.RateLimited",
        OrgError::NoData => "Page.Org.Error.NoData",
    }
}

fn docmeta_error_key(err: DocMetaError) -> &'static str {
    match err {
        DocMetaError::EmptyTarget => "Page.DocMeta.Error.EmptyTarget",
        DocMetaError::InvalidTarget => "Page.DocMeta.Error.InvalidTarget",
        DocMetaError::Network => "Page.DocMeta.Error.Network",
        DocMetaError::TooLarge => "Page.DocMeta.Error.TooLarge",
        DocMetaError::NoData => "Page.DocMeta.Error.NoData",
    }
}

fn pubpaths_error_key(err: PubPathsError) -> &'static str {
    match err {
        PubPathsError::EmptyTarget => "Page.PubPaths.Error.EmptyTarget",
        PubPathsError::InvalidTarget => "Page.PubPaths.Error.InvalidTarget",
        PubPathsError::NoData => "Page.PubPaths.Error.NoData",
    }
}

fn tech_error_key(err: TechError) -> &'static str {
    match err {
        TechError::EmptyTarget => "Page.Tech.Error.EmptyTarget",
        TechError::InvalidTarget => "Page.Tech.Error.InvalidTarget",
        TechError::Network => "Page.Tech.Error.Network",
        TechError::NoData => "Page.Tech.Error.NoData",
    }
}

fn geopath_error_key(err: GeoPathError) -> &'static str {
    match err {
        GeoPathError::EmptyTarget => "Page.GeoPath.Error.EmptyTarget",
        GeoPathError::InvalidTarget => "Page.GeoPath.Error.InvalidTarget",
        GeoPathError::Resolve => "Page.GeoPath.Error.Resolve",
        GeoPathError::NoData => "Page.GeoPath.Error.NoData",
    }
}

fn mention_error_key(err: MentionError) -> &'static str {
    match err {
        MentionError::EmptyTarget => "Page.Mention.Error.EmptyTarget",
        MentionError::InvalidTarget => "Page.Mention.Error.InvalidTarget",
        MentionError::Network => "Page.Mention.Error.Network",
        MentionError::RateLimited => "Page.Mention.Error.RateLimited",
        MentionError::NoData => "Page.Mention.Error.NoData",
    }
}

fn format_mention_log(log: &MentionLog) -> String {
    match log {
        MentionLog::Classified { kind_key } => {
            format!("{} {}", t("Page.Mention.Log.Classified"), t(kind_key))
        }
        MentionLog::Searching { source_key } => t(source_key).to_string(),
        MentionLog::Complete { hits, sources } => {
            format!("{} ({hits}/{sources})", t("Page.Mention.Log.Complete"))
        }
    }
}

fn format_geopath_log(log: &GeoPathLog) -> String {
    match log {
        GeoPathLog::Resolving => t("Page.GeoPath.Log.Resolving").to_string(),
        GeoPathLog::Resolved { count } => {
            format!("{} ({count})", t("Page.GeoPath.Log.Resolved"))
        }
        GeoPathLog::Enriching { ip } => {
            format!("{} {ip}", t("Page.GeoPath.Log.Enriching"))
        }
        GeoPathLog::Complete { points } => {
            format!("{} ({points})", t("Page.GeoPath.Log.Complete"))
        }
    }
}

fn format_pubpaths_log(log: &PubPathsLog) -> String {
    match log {
        PubPathsLog::FetchingRobots => t("Page.PubPaths.Log.FetchingRobots").to_string(),
        PubPathsLog::ParsingRobots { rules } => {
            format!("{} ({rules})", t("Page.PubPaths.Log.ParsingRobots"))
        }
        PubPathsLog::FetchingSitemap { url } => {
            format!("{} {url}", t("Page.PubPaths.Log.FetchingSitemap"))
        }
        PubPathsLog::Probing { path } => {
            format!("{} {path}", t("Page.PubPaths.Log.Probing"))
        }
        PubPathsLog::Complete { hits } => {
            format!("{} ({hits})", t("Page.PubPaths.Log.Complete"))
        }
    }
}

fn format_tech_log(log: &TechLog) -> String {
    match log {
        TechLog::Fetching => t("Page.Tech.Log.Fetching").to_string(),
        TechLog::FollowingRedirect { to } => {
            format!("{} {to}", t("Page.Tech.Log.FollowingRedirect"))
        }
        TechLog::ParsingHtml => t("Page.Tech.Log.ParsingHtml").to_string(),
        TechLog::Complete { scripts, cookies } => {
            format!("{} ({scripts}/{cookies})", t("Page.Tech.Log.Complete"))
        }
    }
}

fn format_docmeta_log(log: &DocMetaLog) -> String {
    match log {
        DocMetaLog::Fetching => t("Page.DocMeta.Log.Fetching").to_string(),
        DocMetaLog::Detected { kind } => {
            format!("{} {kind}", t("Page.DocMeta.Log.Detected"))
        }
        DocMetaLog::Parsing => t("Page.DocMeta.Log.Parsing").to_string(),
        DocMetaLog::Complete { fields } => {
            format!("{} ({fields})", t("Page.DocMeta.Log.Complete"))
        }
    }
}

fn format_org_log(log: &OrgLog) -> String {
    match log {
        OrgLog::Classified { kind_key } => {
            format!("{} {}", t("Page.Org.Log.Classified"), t(kind_key))
        }
        OrgLog::SearchingGithub => t("Page.Org.Log.SearchingGithub").to_string(),
        OrgLog::GithubOrgHit { login } => {
            format!("{} {login}", t("Page.Org.Log.GithubOrgHit"))
        }
        OrgLog::GithubOrgMiss => t("Page.Org.Log.GithubOrgMiss").to_string(),
        OrgLog::SearchingGitlab => t("Page.Org.Log.SearchingGitlab").to_string(),
        OrgLog::GitlabHit { path } => {
            format!("{} {path}", t("Page.Org.Log.GitlabHit"))
        }
        OrgLog::FetchingRepos { login } => {
            format!("{} {login}", t("Page.Org.Log.FetchingRepos"))
        }
        OrgLog::FetchingMembers { login } => {
            format!("{} {login}", t("Page.Org.Log.FetchingMembers"))
        }
        OrgLog::ProbingPackages { slug } => {
            format!("{} {slug}", t("Page.Org.Log.ProbingPackages"))
        }
        OrgLog::ReadingWikipedia => t("Page.Org.Log.ReadingWikipedia").to_string(),
        OrgLog::ResolvingDomain { domain } => {
            format!("{} {domain}", t("Page.Org.Log.ResolvingDomain"))
        }
        OrgLog::ReadingRdap { domain } => {
            format!("{} {domain}", t("Page.Org.Log.ReadingRdap"))
        }
        OrgLog::ReadingDns { domain } => {
            format!("{} {domain}", t("Page.Org.Log.ReadingDns"))
        }
        OrgLog::ReadingMail { domain } => {
            format!("{} {domain}", t("Page.Org.Log.ReadingMail"))
        }
        OrgLog::ReadingTls { domain } => {
            format!("{} {domain}", t("Page.Org.Log.ReadingTls"))
        }
        OrgLog::ReadingWeb { domain } => {
            format!("{} {domain}", t("Page.Org.Log.ReadingWeb"))
        }
        OrgLog::ReadingSecurityTxt { domain } => {
            format!("{} {domain}", t("Page.Org.Log.ReadingSecurityTxt"))
        }
        OrgLog::ReadingAsn { address } => {
            format!("{} {address}", t("Page.Org.Log.ReadingAsn"))
        }
        OrgLog::HarvestingCt { domain } => {
            format!("{} {domain}", t("Page.Org.Log.HarvestingCt"))
        }
        OrgLog::CatalogStarted { total } => {
            format!("{} ({total})", t("Page.Org.Log.CatalogStarted"))
        }
        OrgLog::CatalogProgress { done, total } => {
            format!("{} {done}/{total}", t("Page.Org.Log.CatalogProgress"))
        }
        OrgLog::CatalogHit { id, done, total } => {
            format!("{} {id} ({done}/{total})", t("Page.Org.Log.CatalogHit"))
        }
        OrgLog::CatalogFinished { total, hits } => {
            format!("{} {hits}/{total}", t("Page.Org.Log.CatalogFinished"))
        }
        OrgLog::Analyzing => t("Page.Org.Log.Analyzing").to_string(),
        OrgLog::Complete {
            orgs,
            domains,
            contacts,
            providers,
            catalog_hits,
        } => format!(
            "{} ({orgs}/{domains}/{contacts}/{providers}/{catalog_hits})",
            t("Page.Org.Log.Complete")
        ),
    }
}

fn format_mail_log(log: &MailLog) -> String {
    match log {
        MailLog::ResolvingMx => t("Page.Mail.Log.ResolvingMx").to_string(),
        MailLog::MxFound { count } => {
            format!("{} ({count})", t("Page.Mail.Log.MxFound"))
        }
        MailLog::ReadingSpf => t("Page.Mail.Log.ReadingSpf").to_string(),
        MailLog::SpfInclude { domain } => {
            format!("{} {domain}", t("Page.Mail.Log.SpfInclude"))
        }
        MailLog::ReadingDmarc => t("Page.Mail.Log.ReadingDmarc").to_string(),
        MailLog::ProbingDkim { selector } => {
            format!("{} {selector}", t("Page.Mail.Log.ProbingDkim"))
        }
        MailLog::DkimHit { selector } => {
            format!("{} {selector}", t("Page.Mail.Log.DkimHit"))
        }
        MailLog::ReadingExtras => t("Page.Mail.Log.ReadingExtras").to_string(),
        MailLog::Analyzing => t("Page.Mail.Log.Analyzing").to_string(),
        MailLog::Complete => t("Page.Mail.Log.Complete").to_string(),
    }
}

fn whois_error_key(err: WhoisError) -> &'static str {
    match err {
        WhoisError::EmptyTarget => "Page.Whois.Error.EmptyTarget",
        WhoisError::InvalidTarget => "Page.Whois.Error.InvalidTarget",
        WhoisError::Network => "Page.Whois.Error.Network",
        WhoisError::NoData => "Page.Whois.Error.NoData",
    }
}

fn dns_error_key(err: DnsError) -> &'static str {
    match err {
        DnsError::EmptyTarget => "Page.Dns.Error.EmptyTarget",
        DnsError::InvalidTarget => "Page.Dns.Error.InvalidTarget",
        DnsError::Network => "Page.Dns.Error.Network",
        DnsError::NoData => "Page.Dns.Error.NoData",
    }
}

fn tls_error_key(err: TlsErrorKind) -> &'static str {
    match err {
        TlsErrorKind::EmptyTarget => "Page.Tls.Error.EmptyTarget",
        TlsErrorKind::InvalidTarget => "Page.Tls.Error.InvalidTarget",
        TlsErrorKind::Network => "Page.Tls.Error.Network",
        TlsErrorKind::NoData => "Page.Tls.Error.NoData",
    }
}

fn subdomain_error_key(err: SubdomainError) -> &'static str {
    match err {
        SubdomainError::EmptyTarget => "Page.Subdomain.Error.EmptyTarget",
        SubdomainError::InvalidTarget => "Page.Subdomain.Error.InvalidTarget",
        SubdomainError::Network => "Page.Subdomain.Error.Network",
        SubdomainError::NoData => "Page.Subdomain.Error.NoData",
    }
}

fn portscan_error_key(err: PortscanError) -> &'static str {
    match err {
        PortscanError::EmptyTarget => "Page.PortScan.Error.EmptyTarget",
        PortscanError::InvalidTarget => "Page.PortScan.Error.InvalidTarget",
        PortscanError::EmptyPorts => "Page.PortScan.Error.EmptyPorts",
        PortscanError::InvalidPorts => "Page.PortScan.Error.InvalidPorts",
        PortscanError::TooManyPorts => "Page.PortScan.Error.TooManyPorts",
        PortscanError::Network => "Page.PortScan.Error.Network",
        PortscanError::NoData => "Page.PortScan.Error.NoData",
    }
}

fn traceroute_error_key(err: TracerouteError) -> &'static str {
    match err {
        TracerouteError::EmptyTarget => "Page.Traceroute.Error.EmptyTarget",
        TracerouteError::InvalidTarget => "Page.Traceroute.Error.InvalidTarget",
        TracerouteError::InvalidMaxHops => "Page.Traceroute.Error.InvalidMaxHops",
        TracerouteError::Resolve => "Page.Traceroute.Error.Resolve",
        TracerouteError::Unsupported => "Page.Traceroute.Error.Unsupported",
    }
}

fn hop_kind_key(kind: HopKind) -> &'static str {
    match kind {
        HopKind::Transit => "Page.Traceroute.Kind.Transit",
        HopKind::Destination => "Page.Traceroute.Kind.Destination",
        HopKind::Timeout => "Page.Traceroute.Kind.Timeout",
    }
}

fn draw_traceroute_report(ui: &mut Ui, report: &TracerouteReport) {
    ui.label(RichText::new(&report.target).size(12.0).color(TITLE));
    ui.label(
        RichText::new(format!(
            "{}: {}",
            t("Page.Traceroute.Field.Address"),
            report.address
        ))
        .size(12.0)
        .color(TITLE),
    );
    let reached_key = if report.reached {
        "Page.Traceroute.Field.ReachedYes"
    } else {
        "Page.Traceroute.Field.ReachedNo"
    };
    ui.label(
        RichText::new(format!(
            "{}: {}",
            t("Page.Traceroute.Field.Reached"),
            t(reached_key)
        ))
        .size(12.0)
        .color(TITLE),
    );
    ui.add_space(6.0);

    ui.label(
        RichText::new(t("Page.Traceroute.Section.Hops"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("traceroute_hops")
        .num_columns(4)
        .spacing([18.0, 6.0])
        .min_col_width(56.0)
        .show(ui, |ui| {
            ui.label(
                RichText::new(t("Page.Traceroute.Field.Hop"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.label(
                RichText::new(t("Page.Traceroute.Field.HopAddress"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.label(
                RichText::new(t("Page.Traceroute.Field.Kind"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.label(
                RichText::new(t("Page.Traceroute.Field.Rtts"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.end_row();

            for hop in &report.hops {
                ui.label(
                    RichText::new(hop.hop.to_string())
                        .size(12.0)
                        .color(CARD_TEXT),
                );
                let addr = hop.address.as_deref().unwrap_or("*");
                ui.label(RichText::new(addr).size(12.0).color(CARD_TEXT));
                let kind_color = match hop.kind {
                    HopKind::Destination => CARD_TEXT,
                    HopKind::Transit => CARD_TEXT,
                    HopKind::Timeout => TITLE,
                };
                ui.label(
                    RichText::new(t(hop_kind_key(hop.kind)))
                        .size(12.0)
                        .color(kind_color),
                );
                let rtts = hop
                    .probes
                    .iter()
                    .map(|p| match p.rtt_ms {
                        Some(ms) => format!("{ms} ms"),
                        None => "*".into(),
                    })
                    .collect::<Vec<_>>()
                    .join("  ");
                ui.label(RichText::new(rtts).size(12.0).color(TITLE));
                ui.end_row();
            }
        });

    ui.add_space(10.0);
    ui.collapsing(
        RichText::new(t("Page.Traceroute.Raw")).size(12.0).color(TITLE),
        |ui| {
            ui.monospace(&report.raw);
        },
    );
}

fn pivot_error_key(err: PivotError) -> &'static str {
    match err {
        PivotError::EmptyTarget => "Page.Pivot.Error.EmptyTarget",
        PivotError::InvalidTarget => "Page.Pivot.Error.InvalidTarget",
        PivotError::Resolve => "Page.Pivot.Error.Resolve",
        PivotError::NoData => "Page.Pivot.Error.NoData",
    }
}

fn fingerprint_error_key(err: FingerprintError) -> &'static str {
    match err {
        FingerprintError::EmptyTarget => "Page.Fingerprint.Error.EmptyTarget",
        FingerprintError::InvalidTarget => "Page.Fingerprint.Error.InvalidTarget",
        FingerprintError::Network => "Page.Fingerprint.Error.Network",
        FingerprintError::NoData => "Page.Fingerprint.Error.NoData",
    }
}

fn draw_pivot_report(ui: &mut Ui, report: &PivotReport) {
    ui.label(RichText::new(&report.target).size(12.0).color(TITLE));
    ui.label(
        RichText::new(format!(
            "{}: {}",
            t("Page.Pivot.Field.Addresses"),
            report.addresses.join(", ")
        ))
        .size(12.0)
        .color(TITLE),
    );
    ui.add_space(8.0);

    ui.label(
        RichText::new(format!(
            "{} ({})",
            t("Page.Pivot.Section.SameIp"),
            report.same_ip.len()
        ))
        .size(13.0)
        .color(CARD_TEXT)
        .strong(),
    );
    ui.add_space(4.0);
    if report.same_ip.is_empty() {
        ui.label(
            RichText::new(t("Page.Pivot.Empty.SameIp"))
                .size(12.0)
                .color(TITLE),
        );
    } else {
        for name in &report.same_ip {
            ui.label(RichText::new(name).size(12.0).color(CARD_TEXT));
        }
    }

    ui.add_space(10.0);
    ui.label(
        RichText::new(format!(
            "{} ({})",
            t("Page.Pivot.Section.SameCert"),
            report.same_cert.len()
        ))
        .size(13.0)
        .color(CARD_TEXT)
        .strong(),
    );
    ui.add_space(4.0);
    if report.same_cert.is_empty() {
        ui.label(
            RichText::new(t("Page.Pivot.Empty.SameCert"))
                .size(12.0)
                .color(TITLE),
        );
    } else {
        for name in &report.same_cert {
            ui.label(RichText::new(name).size(12.0).color(CARD_TEXT));
        }
    }

    ui.add_space(10.0);
    ui.collapsing(
        RichText::new(t("Page.Pivot.Raw")).size(12.0).color(TITLE),
        |ui| {
            ui.monospace(&report.raw);
        },
    );
}

fn draw_fingerprint_report(ui: &mut Ui, report: &FingerprintReport) {
    ui.label(RichText::new(&report.target).size(12.0).color(TITLE));
    ui.label(
        RichText::new(format!(
            "{}: {}",
            t("Page.Fingerprint.Field.FinalUrl"),
            report.final_url
        ))
        .size(12.0)
        .color(TITLE),
    );
    ui.label(
        RichText::new(format!(
            "{}: {}",
            t("Page.Fingerprint.Field.Status"),
            report.status
        ))
        .size(12.0)
        .color(TITLE),
    );
    if let Some(title) = report.title.as_ref() {
        ui.label(
            RichText::new(format!("{}: {}", t("Page.Fingerprint.Field.Title"), title))
                .size(12.0)
                .color(TITLE),
        );
    }
    if let Some(server) = report.server.as_ref() {
        ui.label(
            RichText::new(format!("{}: {}", t("Page.Fingerprint.Field.Server"), server))
                .size(12.0)
                .color(TITLE),
        );
    }
    if let Some(powered) = report.powered_by.as_ref() {
        ui.label(
            RichText::new(format!(
                "{}: {}",
                t("Page.Fingerprint.Field.PoweredBy"),
                powered
            ))
            .size(12.0)
            .color(TITLE),
        );
    }
    ui.add_space(8.0);

    if !report.redirects.is_empty() {
        ui.label(
            RichText::new(t("Page.Fingerprint.Section.Redirects"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for hop in &report.redirects {
            ui.label(RichText::new(hop).size(12.0).color(CARD_TEXT));
        }
        ui.add_space(8.0);
    }

    if !report.cdn_waf.is_empty() {
        ui.label(
            RichText::new(t("Page.Fingerprint.Section.CdnWaf"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(report.cdn_waf.join(", "))
                .size(12.0)
                .color(CARD_TEXT),
        );
        ui.add_space(8.0);
    }

    if !report.tech.is_empty() {
        ui.label(
            RichText::new(t("Page.Fingerprint.Section.Tech"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(report.tech.join(", "))
                .size(12.0)
                .color(CARD_TEXT),
        );
        ui.add_space(8.0);
    }

    if !report.headers.is_empty() {
        ui.label(
            RichText::new(t("Page.Fingerprint.Section.Headers"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("fingerprint_headers")
            .num_columns(2)
            .spacing([18.0, 6.0])
            .min_col_width(120.0)
            .show(ui, |ui| {
                for (k, v) in &report.headers {
                    ui.label(RichText::new(k).size(12.0).color(TITLE));
                    ui.label(RichText::new(v).size(12.0).color(CARD_TEXT));
                    ui.end_row();
                }
            });
    }

    ui.add_space(10.0);
    ui.collapsing(
        RichText::new(t("Page.Fingerprint.Raw")).size(12.0).color(TITLE),
        |ui| {
            ui.monospace(&report.raw);
        },
    );
}

fn port_state_key(state: PortState) -> &'static str {
    match state {
        PortState::Open => "Page.PortScan.State.Open",
        PortState::Closed => "Page.PortScan.State.Closed",
        PortState::Filtered => "Page.PortScan.State.Filtered",
    }
}

fn draw_portscan_report(ui: &mut Ui, report: &PortscanReport) {
    ui.label(RichText::new(&report.target).size(12.0).color(TITLE));
    ui.label(
        RichText::new(format!(
            "{}: {}",
            t("Page.PortScan.Field.Address"),
            report.address
        ))
        .size(12.0)
        .color(TITLE),
    );
    let open_count = report
        .hits
        .iter()
        .filter(|h| h.state == PortState::Open)
        .count();
    ui.label(
        RichText::new(format!(
            "{}: {}",
            t("Page.PortScan.Field.OpenCount"),
            open_count
        ))
        .size(12.0)
        .color(TITLE),
    );
    ui.add_space(6.0);

    ui.label(
        RichText::new(t("Page.PortScan.Section.Results"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("portscan_results")
        .num_columns(3)
        .spacing([18.0, 6.0])
        .min_col_width(72.0)
        .show(ui, |ui| {
            ui.label(
                RichText::new(t("Page.PortScan.Field.Port"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.label(
                RichText::new(t("Page.PortScan.Field.State"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.label(
                RichText::new(t("Page.PortScan.Field.Service"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.end_row();

            // Open ports first for readability.
            let mut ordered = report.hits.clone();
            ordered.sort_by_key(|h| match h.state {
                PortState::Open => 0,
                PortState::Closed => 1,
                PortState::Filtered => 2,
            });

            for hit in &ordered {
                let state_color = match hit.state {
                    PortState::Open => Color32::from_rgb(0x3D, 0xC9, 0x7A),
                    PortState::Closed => TITLE,
                    PortState::Filtered => Color32::from_rgb(0xE0, 0xA8, 0x5F),
                };
                ui.label(RichText::new(hit.port.to_string()).size(12.0).color(CARD_TEXT));
                ui.label(
                    RichText::new(t(port_state_key(hit.state)))
                        .size(12.0)
                        .color(state_color),
                );
                ui.label(
                    RichText::new(hit.service_hint)
                        .size(12.0)
                        .color(TITLE),
                );
                ui.end_row();
            }
        });

    ui.add_space(12.0);
    ui.collapsing(
        RichText::new(t("Page.PortScan.Raw")).size(12.0).color(TITLE),
        |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(&report.raw)
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(CARD_TEXT),
                )
                .wrap(),
            );
        },
    );
}

fn draw_subdomain_report(ui: &mut Ui, report: &SubdomainReport) {
    ui.label(RichText::new(&report.target).size(12.0).color(TITLE));
    ui.label(
        RichText::new(format!(
            "{}: {}",
            t("Page.Subdomain.Field.Count"),
            report.hits.len()
        ))
        .size(12.0)
        .color(TITLE),
    );
    ui.add_space(6.0);

    ui.label(
        RichText::new(t("Page.Subdomain.Section.Results"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("subdomain_results")
        .num_columns(2)
        .spacing([18.0, 6.0])
        .min_col_width(160.0)
        .show(ui, |ui| {
            ui.label(
                RichText::new(t("Page.Subdomain.Field.Host"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.label(
                RichText::new(t("Page.Subdomain.Field.Addresses"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.end_row();
            for hit in &report.hits {
                ui.label(RichText::new(&hit.host).size(12.0).color(CARD_TEXT));
                let addrs = if hit.addresses.is_empty() {
                    "-".to_string()
                } else {
                    hit.addresses.join(", ")
                };
                ui.label(RichText::new(addrs).size(12.0).color(TITLE));
                ui.end_row();
            }
        });

    ui.add_space(12.0);
    ui.collapsing(
        RichText::new(t("Page.Subdomain.Raw")).size(12.0).color(TITLE),
        |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(&report.raw)
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(CARD_TEXT),
                )
                .wrap(),
            );
        },
    );
}

fn draw_tls_report(ui: &mut Ui, report: &TlsReport) {
    ui.label(RichText::new(&report.target).size(12.0).color(TITLE));
    ui.add_space(6.0);

    for (i, section) in report.sections.iter().enumerate() {
        if section.rows.is_empty() {
            continue;
        }
        ui.label(
            RichText::new(t(section.title_key))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new(("tls_section", i))
            .num_columns(2)
            .spacing([18.0, 6.0])
            .min_col_width(100.0)
            .show(ui, |ui| {
                for (field_key, value) in &section.rows {
                    ui.label(RichText::new(t(field_key)).size(12.0).color(TITLE));
                    ui.label(RichText::new(value).size(12.0).color(CARD_TEXT));
                    ui.end_row();
                }
            });
        ui.add_space(12.0);
    }

    ui.collapsing(RichText::new(t("Page.Tls.Raw")).size(12.0).color(TITLE), |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(&report.raw)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            )
            .wrap(),
        );
    });
}

fn draw_dns_report(ui: &mut Ui, report: &DnsReport) {
    ui.label(RichText::new(&report.target).size(12.0).color(TITLE));
    ui.add_space(6.0);
    ui.label(
        RichText::new(t("Page.Dns.Section.Records"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("dns_records")
        .num_columns(2)
        .spacing([18.0, 6.0])
        .min_col_width(72.0)
        .show(ui, |ui| {
            ui.label(
                RichText::new(t("Page.Dns.Field.Type"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.label(
                RichText::new(t("Page.Dns.Field.Value"))
                    .size(12.0)
                    .color(TITLE)
                    .strong(),
            );
            ui.end_row();
            for record in &report.records {
                ui.label(RichText::new(&record.type_name).size(12.0).color(TITLE));
                ui.label(RichText::new(&record.value).size(12.0).color(CARD_TEXT));
                ui.end_row();
            }
        });

    ui.add_space(12.0);
    ui.collapsing(RichText::new(t("Page.Dns.Raw")).size(12.0).color(TITLE), |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(&report.raw)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            )
            .wrap(),
        );
    });
}

fn draw_whois_report(ui: &mut Ui, report: &WhoisReport) {
    let source_key = match report.source {
        LookupSource::Rdap => "Page.Whois.Source.Rdap",
        LookupSource::Whois => "Page.Whois.Source.Whois",
    };
    ui.label(RichText::new(t(source_key)).size(12.0).color(TITLE));
    ui.add_space(6.0);

    for section in &report.sections {
        if section.rows.is_empty() {
            continue;
        }
        ui.label(
            RichText::new(t(section.title_key))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new(section.title_key)
            .num_columns(2)
            .spacing([18.0, 6.0])
            .min_col_width(120.0)
            .show(ui, |ui| {
                for (field_key, value) in &section.rows {
                    ui.label(RichText::new(t(field_key)).size(12.0).color(TITLE));
                    ui.label(RichText::new(value).size(12.0).color(CARD_TEXT));
                    ui.end_row();
                }
            });
        ui.add_space(12.0);
        ui.painter().hline(
            ui.max_rect().x_range(),
            ui.cursor().top(),
            Stroke::new(1.0_f32, BORDER),
        );
        ui.add_space(10.0);
    }

    ui.collapsing(RichText::new(t("Page.Whois.Raw")).size(12.0).color(TITLE), |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(&report.raw)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            )
            .wrap(),
        );
    });
}

fn draw_asn_report(ui: &mut Ui, report: &AsnReport) {
    egui::Grid::new("asn_query_meta")
        .num_columns(2)
        .spacing([18.0, 6.0])
        .min_col_width(120.0)
        .show(ui, |ui| {
            ui.label(RichText::new(t("Page.Asn.Field.Query")).size(12.0).color(TITLE));
            ui.label(RichText::new(&report.query).size(12.0).color(CARD_TEXT));
            ui.end_row();
            if report.query != report.address {
                ui.label(RichText::new(t("Page.Asn.Field.Address")).size(12.0).color(TITLE));
                ui.label(RichText::new(&report.address).size(12.0).color(CARD_TEXT));
                ui.end_row();
            }
        });
    ui.add_space(10.0);

    for section in &report.sections {
        if section.rows.is_empty() {
            continue;
        }
        ui.label(
            RichText::new(t(section.title_key))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new(section.title_key)
            .num_columns(2)
            .spacing([18.0, 6.0])
            .min_col_width(120.0)
            .show(ui, |ui| {
                for (field_key, value) in &section.rows {
                    ui.label(RichText::new(t(field_key)).size(12.0).color(TITLE));
                    ui.label(RichText::new(value).size(12.0).color(CARD_TEXT));
                    ui.end_row();
                }
            });
        ui.add_space(12.0);
        ui.painter().hline(
            ui.max_rect().x_range(),
            ui.cursor().top(),
            Stroke::new(1.0_f32, BORDER),
        );
        ui.add_space(10.0);
    }

    ui.collapsing(RichText::new(t("Page.Asn.Raw")).size(12.0).color(TITLE), |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(&report.raw)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            )
            .wrap(),
        );
    });
}

fn draw_gitid_report(ui: &mut Ui, report: &GitIdReport) {
    let source_key = match report.source {
        GitIdSourceKind::Local => "Page.GitId.Source.Local",
        GitIdSourceKind::GitHub => "Page.GitId.Source.GitHub",
    };
    ui.label(RichText::new(t(source_key)).size(12.0).color(TITLE));
    ui.add_space(8.0);

    draw_gitid_kpi_row(ui, report);
    ui.add_space(12.0);

    ui.label(
        RichText::new(t("Page.GitId.Section.Insights"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    let day_keys = [
        "Page.GitId.Day.Mon",
        "Page.GitId.Day.Tue",
        "Page.GitId.Day.Wed",
        "Page.GitId.Day.Thu",
        "Page.GitId.Day.Fri",
        "Page.GitId.Day.Sat",
        "Page.GitId.Day.Sun",
    ];
    let peak_day = day_keys
        .get(report.peak_weekday as usize)
        .copied()
        .unwrap_or("Page.GitId.Day.Mon");
    let span = if report.first_date.is_empty() {
        "—".to_string()
    } else {
        format!("{} → {}", report.first_date, report.last_date)
    };
    let top_author = if report.top_author_name.is_empty() {
        "—"
    } else {
        report.top_author_name.as_str()
    };
    egui::Grid::new("gitid_insights")
        .num_columns(2)
        .spacing([18.0, 5.0])
        .min_col_width(130.0)
        .show(ui, |ui| {
            insight_row(
                ui,
                "Page.GitId.Field.Timezone",
                &format!("UTC {} · {}", report.primary_tz, t(report.region_key)),
            );
            insight_row(
                ui,
                "Page.GitId.Field.TzConsistency",
                &format!(
                    "{:.0}% · {} {}",
                    report.tz_consistency,
                    report.tz_diversity,
                    t("Page.GitId.Field.TzDiversity")
                ),
            );
            insight_row(ui, "Page.GitId.Field.Chronotype", t(report.chronotype_key));
            insight_row(ui, "Page.GitId.Field.WorkStyle", t(report.work_style_key));
            insight_row(
                ui,
                "Page.GitId.Field.PeakHour",
                &format!("{:02}:00", report.peak_hour),
            );
            insight_row(ui, "Page.GitId.Field.PeakWeekday", t(peak_day));
            insight_row(
                ui,
                "Page.GitId.Field.TopAuthor",
                &format!("{top_author} ({:.1}%)", report.top_author_share),
            );
            insight_row(
                ui,
                "Page.GitId.Field.EmailMix",
                &format!(
                    "{} {:.0}% · {} {:.0}% · {} {:.0}%",
                    t("Page.GitId.Field.MixCorp"),
                    report.email_corp_share,
                    t("Page.GitId.Field.MixPersonal"),
                    report.email_personal_share,
                    t("Page.GitId.Field.MixPrivacy"),
                    report.email_privacy_share
                ),
            );
            insight_row(ui, "Page.GitId.Field.ActiveSpan", &span);
            insight_row(
                ui,
                "Page.GitId.Field.ActiveDays",
                &report.active_days.to_string(),
            );
            insight_row(
                ui,
                "Page.GitId.Field.NightRatio",
                &format!("{:.1}%", report.night_ratio),
            );
            insight_row(
                ui,
                "Page.GitId.Field.WeekendRatio",
                &format!("{:.1}%", report.weekend_ratio),
            );
        });

    ui.add_space(12.0);
    ui.label(
        RichText::new(t("Page.GitId.Section.Hours"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    draw_hour_bars(ui, &report.hours);

    ui.add_space(10.0);
    ui.label(
        RichText::new(t("Page.GitId.Section.Punchcard"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    draw_punchcard(ui, &report.matrix);

    if !report.top_org_domains.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.GitId.Section.OrgDomains"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("gitid_orgs")
            .num_columns(3)
            .spacing([14.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.GitId.Field.Domain")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.GitId.Field.Count")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.GitId.Field.Share")).size(11.0).color(TITLE));
                ui.end_row();
                for row in report.top_org_domains.iter().take(6) {
                    let share = if report.total_commits > 0 {
                        (row.count as f32 / report.total_commits as f32) * 100.0
                    } else {
                        0.0
                    };
                    ui.label(
                        RichText::new(&row.domain)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.label(RichText::new(row.count.to_string()).size(12.0).color(CARD_TEXT));
                    ui.label(
                        RichText::new(format!("{share:.1}%"))
                            .size(12.0)
                            .color(CARD_TEXT),
                    );
                    ui.end_row();
                }
            });
    }

    ui.add_space(12.0);
    ui.label(
        RichText::new(t("Page.GitId.Section.Identities"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("gitid_identities_top")
        .num_columns(3)
        .spacing([14.0, 4.0])
        .show(ui, |ui| {
            ui.label(RichText::new(t("Page.GitId.Field.Name")).size(11.0).color(TITLE));
            ui.label(RichText::new(t("Page.GitId.Field.Email")).size(11.0).color(TITLE));
            ui.label(RichText::new(t("Page.GitId.Field.Count")).size(11.0).color(TITLE));
            ui.end_row();
            for id in report.identities.iter().take(8) {
                let name = if id.name.is_empty() { "—" } else { id.name.as_str() };
                let email = if id.email.is_empty() {
                    "—"
                } else {
                    id.email.as_str()
                };
                ui.label(RichText::new(name).size(12.0).color(CARD_TEXT));
                ui.label(
                    RichText::new(email)
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(CARD_TEXT),
                );
                ui.label(RichText::new(id.count.to_string()).size(12.0).color(CARD_TEXT));
                ui.end_row();
            }
        });

    draw_alias_section(ui, t("Page.GitId.Section.NameAliases"), &report.name_aliases);
    draw_alias_section(ui, t("Page.GitId.Section.EmailAliases"), &report.email_aliases);

    ui.add_space(10.0);
    ui.collapsing(
        RichText::new(t("Page.GitId.Section.Details"))
            .size(12.0)
            .color(TITLE),
        |ui| {
            draw_gitid_email_table(
                ui,
                t("Page.GitId.Section.EmailCorp"),
                &report.email_corp,
                report.total_commits,
            );
            draw_gitid_email_table(
                ui,
                t("Page.GitId.Section.EmailPersonal"),
                &report.email_personal,
                report.total_commits,
            );
            draw_gitid_email_table(
                ui,
                t("Page.GitId.Section.EmailPrivacy"),
                &report.email_privacy,
                report.total_commits,
            );

            ui.add_space(8.0);
            ui.label(
                RichText::new(t("Page.GitId.Section.Timezones"))
                    .size(12.0)
                    .color(CARD_TEXT)
                    .strong(),
            );
            ui.add_space(4.0);
            for tz in report.timezones.iter().take(6) {
                let share = if report.total_commits > 0 {
                    (tz.count as f32 / report.total_commits as f32) * 100.0
                } else {
                    0.0
                };
                ui.label(
                    RichText::new(format!(
                        "{}  {}  {:.1}%  {}",
                        tz.tz,
                        tz.count,
                        share,
                        t(tz.region_key)
                    ))
                    .size(12.0)
                    .color(CARD_TEXT),
                );
            }
        },
    );
}

fn insight_row(ui: &mut Ui, key: &'static str, value: &str) {
    ui.label(RichText::new(t(key)).size(12.0).color(TITLE));
    ui.label(RichText::new(value).size(12.0).color(CARD_TEXT));
    ui.end_row();
}

fn draw_idpivot_report(ui: &mut Ui, report: &IdPivotReport) {
    ui.label(
        RichText::new(t("Page.IdPivot.Section.Summary"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("idpivot_summary")
        .num_columns(2)
        .spacing([18.0, 6.0])
        .min_col_width(120.0)
        .show(ui, |ui| {
            insight_row(ui, "Page.IdPivot.Field.Query", &report.query);
            insight_row(ui, "Page.IdPivot.Field.Kind", t(report.kind_key));
            insight_row(
                ui,
                "Page.IdPivot.Field.CommitHits",
                &report.commit_hits.to_string(),
            );
            insight_row(
                ui,
                "Page.IdPivot.Field.Accounts",
                &report.accounts.len().to_string(),
            );
            insight_row(
                ui,
                "Page.IdPivot.Field.Repos",
                &report.repos.len().to_string(),
            );
            insight_row(
                ui,
                "Page.IdPivot.Field.Orgs",
                &report.orgs.len().to_string(),
            );
        });

    if !report.accounts.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.IdPivot.Section.Accounts"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for account in &report.accounts {
            ui.label(
                RichText::new(format!(
                    "{}  ·  {} hits  ·  {} repos  ·  {} followers",
                    account.login, account.commit_hits, account.public_repos, account.followers
                ))
                .size(12.0)
                .color(CARD_TEXT)
                .strong(),
            );
            if !account.name.is_empty() {
                ui.label(
                    RichText::new(format!("{}: {}", t("Page.IdPivot.Field.Name"), account.name))
                        .size(12.0)
                        .color(TITLE),
                );
            }
            if !account.company.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.IdPivot.Field.Company"),
                        account.company
                    ))
                    .size(12.0)
                    .color(TITLE),
                );
            }
            if !account.location.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.IdPivot.Field.Location"),
                        account.location
                    ))
                    .size(12.0)
                    .color(TITLE),
                );
            }
            if !account.email.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.IdPivot.Field.Email"),
                        account.email
                    ))
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
                );
            }
            if !account.blog.is_empty() {
                ui.label(
                    RichText::new(format!("{}: {}", t("Page.IdPivot.Field.Blog"), account.blog))
                        .size(12.0)
                        .color(TITLE),
                );
            }
            if !account.html_url.is_empty() {
                ui.label(
                    RichText::new(&account.html_url)
                        .size(11.0)
                        .family(FontFamily::Monospace)
                        .color(TITLE),
                );
            }
            ui.add_space(8.0);
        }
    }

    if !report.repos.is_empty() {
        ui.add_space(6.0);
        ui.label(
            RichText::new(t("Page.IdPivot.Section.Repos"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("idpivot_repos")
            .num_columns(4)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.IdPivot.Field.Repo")).size(11.0).color(TITLE));
                ui.label(
                    RichText::new(t("Page.IdPivot.Field.Language"))
                        .size(11.0)
                        .color(TITLE),
                );
                ui.label(RichText::new(t("Page.IdPivot.Field.Stars")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.IdPivot.Field.Owner")).size(11.0).color(TITLE));
                ui.end_row();
                for repo in report.repos.iter().take(40) {
                    ui.label(
                        RichText::new(&repo.full_name)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    let lang = if repo.language.is_empty() {
                        "—"
                    } else {
                        repo.language.as_str()
                    };
                    ui.label(RichText::new(lang).size(12.0).color(CARD_TEXT));
                    ui.label(RichText::new(repo.stars.to_string()).size(12.0).color(CARD_TEXT));
                    ui.label(RichText::new(&repo.owner_login).size(12.0).color(CARD_TEXT));
                    ui.end_row();
                }
            });
    }

    if !report.orgs.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.IdPivot.Section.Orgs"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for org in &report.orgs {
            let desc = if org.description.is_empty() {
                String::new()
            } else {
                format!(" — {}", org.description)
            };
            ui.label(
                RichText::new(format!("{}{desc}", org.login))
                    .size(12.0)
                    .color(CARD_TEXT),
            );
        }
    }

    if !report.observed.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.IdPivot.Section.Observed"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("idpivot_observed")
            .num_columns(3)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.IdPivot.Field.Name")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.IdPivot.Field.Email")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.IdPivot.Field.Count")).size(11.0).color(TITLE));
                ui.end_row();
                for row in report.observed.iter().take(30) {
                    let name = if row.name.is_empty() { "—" } else { row.name.as_str() };
                    let email = if row.email.is_empty() {
                        "—"
                    } else {
                        row.email.as_str()
                    };
                    ui.label(RichText::new(name).size(12.0).color(CARD_TEXT));
                    ui.label(
                        RichText::new(email)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.label(RichText::new(row.count.to_string()).size(12.0).color(CARD_TEXT));
                    ui.end_row();
                }
            });
    }

    let _ = report.kind;
}

fn draw_mail_report(ui: &mut Ui, report: &MailReport) {
    if !report.findings.is_empty() {
        ui.label(
            RichText::new(t("Page.Mail.Section.Findings"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for key in &report.findings {
            ui.label(RichText::new(t(key)).size(12.0).color(CARD_TEXT));
        }
        ui.add_space(12.0);
    }

    if !report.mx.is_empty() {
        ui.label(
            RichText::new(t("Page.Mail.Section.Mx"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("mail_mx")
            .num_columns(2)
            .spacing([14.0, 5.0])
            .show(ui, |ui| {
                ui.label(
                    RichText::new(t("Page.Mail.Field.Preference"))
                        .size(11.0)
                        .color(TITLE),
                );
                ui.label(RichText::new(t("Page.Mail.Field.Host")).size(11.0).color(TITLE));
                ui.end_row();
                for row in &report.mx {
                    ui.label(
                        RichText::new(row.preference.to_string())
                            .size(12.0)
                            .color(CARD_TEXT),
                    );
                    ui.label(
                        RichText::new(&row.host)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.end_row();
                }
            });
        ui.add_space(12.0);
    }

    if !report.spf.is_empty() {
        ui.label(
            RichText::new(t("Page.Mail.Section.Spf"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for row in &report.spf {
            ui.label(
                RichText::new(&row.domain)
                    .size(12.0)
                    .color(CARD_TEXT)
                    .strong(),
            );
            ui.label(
                RichText::new(&row.raw)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
            );
            ui.add_space(6.0);
        }
        ui.add_space(6.0);
    }

    if let Some(dmarc) = report.dmarc.as_ref() {
        ui.label(
            RichText::new(t("Page.Mail.Section.Dmarc"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(dmarc)
                .size(12.0)
                .family(FontFamily::Monospace)
                .color(CARD_TEXT),
        );
        ui.add_space(12.0);
    }

    if !report.dkim.is_empty() {
        ui.label(
            RichText::new(t("Page.Mail.Section.Dkim"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for row in &report.dkim {
            ui.label(
                RichText::new(format!("{}: {}", t("Page.Mail.Field.Selector"), row.selector))
                    .size(12.0)
                    .color(CARD_TEXT)
                    .strong(),
            );
            ui.label(
                RichText::new(&row.raw)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
            );
            ui.add_space(6.0);
        }
        ui.add_space(6.0);
    }

    if !report.extras.is_empty() {
        ui.label(
            RichText::new(t("Page.Mail.Section.Extras"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for row in &report.extras {
            ui.label(
                RichText::new(&row.name)
                    .size(12.0)
                    .color(CARD_TEXT)
                    .strong(),
            );
            ui.label(
                RichText::new(&row.raw)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
            );
            ui.add_space(6.0);
        }
    }

    ui.add_space(10.0);
    ui.collapsing(RichText::new(t("Page.Mail.Raw")).size(12.0).color(TITLE), |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(&report.raw)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            )
            .wrap(),
        );
    });
}

fn draw_org_report(ui: &mut Ui, report: &OrgReport) {
    if !report.findings.is_empty() {
        ui.label(
            RichText::new(t("Page.Org.Section.Findings"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for key in &report.findings {
            ui.label(RichText::new(t(key)).size(12.0).color(CARD_TEXT));
        }
        ui.add_space(12.0);
    }

    ui.label(
        RichText::new(t("Page.Org.Section.Summary"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("org_summary")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            ui.label(RichText::new(t("Page.Org.Field.Query")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.query)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Org.Field.Kind")).size(12.0).color(TITLE));
            ui.label(RichText::new(t(report.kind_key)).size(12.0).color(CARD_TEXT));
            ui.end_row();
            ui.label(RichText::new(t("Page.Org.Field.Orgs")).size(12.0).color(TITLE));
            ui.label(
                RichText::new((report.github.len() + report.gitlab.len()).to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Org.Field.Domains")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.domains.len().to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Org.Field.Contacts")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.contacts.len().to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Org.Field.Providers")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.providers.len().to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Org.Field.Packages")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.packages.len().to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Org.Field.Catalog")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(format!("{}/{}", report.catalog_hits, report.catalog_total))
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Org.Field.Repos")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.repos.len().to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
        });

    if let Some(wiki) = report.wiki.as_ref() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Wiki"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        ui.label(RichText::new(&wiki.title).size(13.0).color(CARD_TEXT).strong());
        if !wiki.extract.is_empty() {
            ui.label(RichText::new(&wiki.extract).size(12.0).color(TITLE));
        }
        if !wiki.url.is_empty() {
            ui.label(
                RichText::new(&wiki.url)
                    .size(11.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
            );
        }
    }

    if !report.contacts.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Contacts"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("org_contacts")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.Org.Field.Contact")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Org.Field.Source")).size(11.0).color(TITLE));
                ui.end_row();
                for row in &report.contacts {
                    ui.label(
                        RichText::new(&row.value)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.label(RichText::new(t(row.source_key)).size(12.0).color(TITLE));
                    ui.end_row();
                }
            });
    }

    if !report.providers.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Providers"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("org_providers")
            .num_columns(3)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.Org.Field.Provider")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Org.Field.Category")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Org.Field.Evidence")).size(11.0).color(TITLE));
                ui.end_row();
                for row in &report.providers {
                    ui.label(RichText::new(&row.name).size(12.0).color(CARD_TEXT));
                    ui.label(RichText::new(t(row.category_key)).size(12.0).color(TITLE));
                    ui.label(
                        RichText::new(&row.evidence)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(TITLE),
                    );
                    ui.end_row();
                }
            });
    }

    if !report.github.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Github"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for org in &report.github {
            let title = if org.name.is_empty() {
                org.login.clone()
            } else {
                format!("{} ({})", org.name, org.login)
            };
            ui.label(RichText::new(title).size(13.0).color(CARD_TEXT).strong());
            if !org.description.is_empty() {
                ui.label(RichText::new(&org.description).size(12.0).color(TITLE));
            }
            let verified = if org.verified {
                t("Page.Org.Value.Yes")
            } else {
                t("Page.Org.Value.No")
            };
            ui.label(
                RichText::new(format!(
                    "{}: {}  ·  {}: {}  ·  {}: {}",
                    t("Page.Org.Field.ReposPublic"),
                    org.public_repos,
                    t("Page.Org.Field.Followers"),
                    org.followers,
                    t("Page.Org.Field.Verified"),
                    verified
                ))
                .size(12.0)
                .color(TITLE),
            );
            if !org.blog.is_empty() {
                ui.label(
                    RichText::new(format!("{}: {}", t("Page.Org.Field.Blog"), org.blog))
                        .size(12.0)
                        .color(TITLE),
                );
            }
            if !org.location.is_empty() {
                ui.label(
                    RichText::new(format!("{}: {}", t("Page.Org.Field.Location"), org.location))
                        .size(12.0)
                        .color(TITLE),
                );
            }
            if !org.email.is_empty() {
                ui.label(
                    RichText::new(format!("{}: {}", t("Page.Org.Field.Email"), org.email))
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(TITLE),
                );
            }
            if !org.html_url.is_empty() {
                ui.label(
                    RichText::new(&org.html_url)
                        .size(11.0)
                        .family(FontFamily::Monospace)
                        .color(TITLE),
                );
            }
            ui.add_space(8.0);
        }
    }

    if !report.gitlab.is_empty() {
        ui.add_space(6.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Gitlab"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for group in &report.gitlab {
            ui.label(
                RichText::new(format!("{} ({})", group.name, group.path))
                    .size(13.0)
                    .color(CARD_TEXT)
                    .strong(),
            );
            if !group.description.is_empty() {
                ui.label(RichText::new(&group.description).size(12.0).color(TITLE));
            }
            if !group.visibility.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.Org.Field.Visibility"),
                        group.visibility
                    ))
                    .size(12.0)
                    .color(TITLE),
                );
            }
            if !group.web_url.is_empty() {
                ui.label(
                    RichText::new(&group.web_url)
                        .size(11.0)
                        .family(FontFamily::Monospace)
                        .color(TITLE),
                );
            }
            ui.add_space(6.0);
        }
    }

    if !report.packages.is_empty() {
        ui.add_space(6.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Packages"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("org_packages")
            .num_columns(3)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.Org.Field.Ecosystem")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Org.Field.Name")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Org.Field.Detail")).size(11.0).color(TITLE));
                ui.end_row();
                for pkg in &report.packages {
                    ui.label(RichText::new(&pkg.ecosystem).size(12.0).color(CARD_TEXT));
                    ui.label(
                        RichText::new(&pkg.name)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    let detail = if pkg.detail.is_empty() {
                        "-"
                    } else {
                        pkg.detail.as_str()
                    };
                    ui.label(RichText::new(detail).size(12.0).color(TITLE));
                    ui.end_row();
                }
            });
    }

    if !report.domains.is_empty() {
        ui.add_space(6.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Domains"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for domain in &report.domains {
            ui.label(
                RichText::new(&domain.domain)
                    .size(13.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT)
                    .strong(),
            );
            if !domain.registrant.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.Org.Field.Registrant"),
                        domain.registrant
                    ))
                    .size(12.0)
                    .color(TITLE),
                );
            }
            if let Some(web) = domain.web.as_ref() {
                if !web.title.is_empty() {
                    ui.label(
                        RichText::new(format!("{}: {}", t("Page.Org.Field.WebTitle"), web.title))
                            .size(12.0)
                            .color(TITLE),
                    );
                }
                if !web.final_url.is_empty() {
                    ui.label(
                        RichText::new(format!("{}: {}", t("Page.Org.Field.WebUrl"), web.final_url))
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(TITLE),
                    );
                }
                if !web.server.is_empty() {
                    ui.label(
                        RichText::new(format!("{}: {}", t("Page.Org.Field.WebServer"), web.server))
                            .size(12.0)
                            .color(TITLE),
                    );
                }
            }
            if let Some(tls) = domain.tls.as_ref() {
                if !tls.organization.is_empty() {
                    ui.label(
                        RichText::new(format!("{}: {}", t("Page.Org.Field.TlsOrg"), tls.organization))
                            .size(12.0)
                            .color(TITLE),
                    );
                }
                if !tls.common_name.is_empty() {
                    ui.label(
                        RichText::new(format!("{}: {}", t("Page.Org.Field.TlsCn"), tls.common_name))
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(TITLE),
                    );
                }
                if !tls.subject.is_empty() {
                    ui.label(
                        RichText::new(format!("{}: {}", t("Page.Org.Field.TlsSubject"), tls.subject))
                            .size(12.0)
                            .color(TITLE),
                    );
                }
                if !tls.issuer.is_empty() {
                    ui.label(
                        RichText::new(format!("{}: {}", t("Page.Org.Field.TlsIssuer"), tls.issuer))
                            .size(12.0)
                            .color(TITLE),
                    );
                }
                if !tls.sans.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "{}: {}",
                            t("Page.Org.Field.TlsSan"),
                            tls.sans.join(", ")
                        ))
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(TITLE),
                    );
                }
            }
            if !domain.addresses.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.Org.Field.Addresses"),
                        domain.addresses.join(", ")
                    ))
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
                );
            }
            for asn in &domain.asns {
                ui.label(
                    RichText::new(format!(
                        "{} {} · {}: {} · {}: {}",
                        t("Page.Org.Field.Asn"),
                        if asn.asn.is_empty() { "-" } else { asn.asn.as_str() },
                        t("Page.Org.Field.AsnOrg"),
                        if asn.org.is_empty() { "-" } else { asn.org.as_str() },
                        t("Page.Org.Field.Network"),
                        if asn.network.is_empty() {
                            "-"
                        } else {
                            asn.network.as_str()
                        }
                    ))
                    .size(12.0)
                    .color(TITLE),
                );
            }
            if !domain.name_servers.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.Org.Field.NameServers"),
                        domain.name_servers.join(", ")
                    ))
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
                );
            }
            if !domain.mx.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.Org.Field.Mx"),
                        domain.mx.join(", ")
                    ))
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
                );
            }
            if !domain.spf_includes.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        t("Page.Org.Field.SpfIncludes"),
                        domain.spf_includes.join(", ")
                    ))
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
                );
            }
            if !domain.dmarc.is_empty() {
                ui.label(
                    RichText::new(format!("{}: {}", t("Page.Org.Field.Dmarc"), domain.dmarc))
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(TITLE),
                );
            }
            if !domain.security_contacts.is_empty() {
                ui.label(
                    RichText::new(t("Page.Org.Field.SecurityTxt"))
                        .size(12.0)
                        .color(TITLE),
                );
                for line in &domain.security_contacts {
                    ui.label(
                        RichText::new(line)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                }
            }
            if !domain.related_hosts.is_empty() {
                ui.label(
                    RichText::new(t("Page.Org.Field.RelatedHosts"))
                        .size(12.0)
                        .color(TITLE),
                );
                for host in &domain.related_hosts {
                    ui.label(
                        RichText::new(host)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                }
            }
            ui.add_space(8.0);
        }
    }

    if !report.repos.is_empty() {
        ui.add_space(6.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Repos"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("org_repos")
            .num_columns(3)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.Org.Field.Repo")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Org.Field.Language")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Org.Field.Stars")).size(11.0).color(TITLE));
                ui.end_row();
                for repo in &report.repos {
                    ui.label(
                        RichText::new(&repo.full_name)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    let lang = if repo.language.is_empty() {
                        "-"
                    } else {
                        repo.language.as_str()
                    };
                    ui.label(RichText::new(lang).size(12.0).color(CARD_TEXT));
                    ui.label(RichText::new(repo.stars.to_string()).size(12.0).color(CARD_TEXT));
                    ui.end_row();
                }
            });
    }

    if !report.members.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Org.Section.Members"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for member in &report.members {
            ui.label(
                RichText::new(&member.login)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
        }
    }

    // Catalog last + collapsed by default so deep sections stay reachable.
    let catalog_hits: Vec<_> = report
        .catalog
        .iter()
        .filter(|h| matches!(h.outcome, org_probe::ProbeOutcome::Hit))
        .collect();
    if !catalog_hits.is_empty() {
        ui.add_space(12.0);
        egui::CollapsingHeader::new(
            RichText::new(format!(
                "{} ({})",
                t("Page.Org.Section.Catalog"),
                catalog_hits.len()
            ))
            .size(13.0)
            .color(CARD_TEXT),
        )
        .default_open(false)
        .show(ui, |ui| {
            egui::Grid::new("org_catalog")
                .num_columns(3)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new(t("Page.Org.Field.SourceId")).size(11.0).color(TITLE));
                    ui.label(RichText::new(t("Page.Org.Field.Category")).size(11.0).color(TITLE));
                    ui.label(RichText::new(t("Page.Org.Field.Url")).size(11.0).color(TITLE));
                    ui.end_row();
                    for row in &catalog_hits {
                        ui.label(
                            RichText::new(&row.id)
                                .size(12.0)
                                .family(FontFamily::Monospace)
                                .color(CARD_TEXT),
                        );
                        ui.label(RichText::new(t(row.category_key)).size(12.0).color(TITLE));
                        ui.label(
                            RichText::new(&row.url)
                                .size(11.0)
                                .family(FontFamily::Monospace)
                                .color(TITLE),
                        );
                        ui.end_row();
                    }
                });
        });
    }

    let _ = report.kind;
}


fn draw_pubpaths_report(ui: &mut Ui, report: &PubPathsReport) {
    if !report.findings.is_empty() {
        ui.label(
            RichText::new(t("Page.PubPaths.Section.Findings"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for key in &report.findings {
            ui.label(RichText::new(t(key)).size(12.0).color(CARD_TEXT));
        }
        ui.add_space(12.0);
    }

    ui.label(
        RichText::new(t("Page.PubPaths.Section.Summary"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("pubpaths_summary")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            ui.label(RichText::new(t("Page.PubPaths.Field.Target")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.target)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.PubPaths.Field.BaseUrl")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.base_url)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.PubPaths.Field.Robots")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(if report.robots_present {
                    t("Page.PubPaths.Value.Present")
                } else {
                    t("Page.PubPaths.Value.Missing")
                })
                .size(12.0)
                .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.PubPaths.Field.SitemapCount")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.sitemap_urls.len().to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
        });

    if !report.robots_rules.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.PubPaths.Section.RobotsRules"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("pubpaths_robots")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.PubPaths.Field.Directive")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.PubPaths.Field.Value")).size(11.0).color(TITLE));
                ui.end_row();
                for row in report.robots_rules.iter().take(60) {
                    ui.label(RichText::new(&row.directive).size(12.0).color(CARD_TEXT));
                    ui.label(
                        RichText::new(&row.value)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.end_row();
                }
            });
    }

    let probe_hits: Vec<_> = report
        .hits
        .iter()
        .filter(|h| h.kind != "listed")
        .collect();
    if !probe_hits.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.PubPaths.Section.Hits"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("pubpaths_hits")
            .num_columns(4)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.PubPaths.Field.Path")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.PubPaths.Field.Status")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.PubPaths.Field.Kind")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.PubPaths.Field.Note")).size(11.0).color(TITLE));
                ui.end_row();
                for row in probe_hits.iter().take(80) {
                    ui.label(
                        RichText::new(&row.path)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.label(
                        RichText::new(if row.status == 0 {
                            "-".into()
                        } else {
                            row.status.to_string()
                        })
                        .size(12.0)
                        .color(CARD_TEXT),
                    );
                    ui.label(RichText::new(&row.kind).size(12.0).color(CARD_TEXT));
                    ui.label(RichText::new(&row.note).size(12.0).color(TITLE));
                    ui.end_row();
                }
            });
    }

    if !report.sitemap_urls.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.PubPaths.Section.SitemapUrls"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for url in report.sitemap_urls.iter().take(60) {
            ui.label(
                RichText::new(url)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
        }
    }
}


fn draw_mention_report(ui: &mut Ui, report: &MentionReport) {
    if !report.findings.is_empty() {
        ui.label(
            RichText::new(t("Page.Mention.Section.Findings"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for key in &report.findings {
            ui.label(RichText::new(t(key)).size(12.0).color(CARD_TEXT));
        }
        ui.add_space(12.0);
    }

    ui.label(
        RichText::new(t("Page.Mention.Section.Summary"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("mention_summary")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            ui.label(RichText::new(t("Page.Mention.Field.Query")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.query)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Mention.Field.Kind")).size(12.0).color(TITLE));
            ui.label(RichText::new(t(report.kind_key)).size(12.0).color(CARD_TEXT));
            ui.end_row();
            ui.label(RichText::new(t("Page.Mention.Field.Hits")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.hits.len().to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
        });

    ui.add_space(12.0);
    ui.label(
        RichText::new(t("Page.Mention.Section.Hits"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    for hit in &report.hits {
        ui.add_space(6.0);
        ui.label(
            RichText::new(t(hit.source_key))
                .size(11.0)
                .color(TITLE),
        );
        ui.label(
            RichText::new(&hit.title)
                .size(12.0)
                .color(CARD_TEXT)
                .strong(),
        );
        if !hit.url.is_empty() {
            ui.label(
                RichText::new(&hit.url)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
        }
        if !hit.when.is_empty() {
            ui.label(
                RichText::new(&hit.when)
                    .size(11.0)
                    .family(FontFamily::Monospace)
                    .color(TITLE),
            );
        }
        if !hit.snippet.is_empty() {
            ui.label(
                RichText::new(&hit.snippet)
                    .size(12.0)
                    .color(CARD_TEXT),
            );
        }
    }
}

fn draw_geopath_report(ui: &mut Ui, report: &GeoPathReport) {
    if !report.findings.is_empty() {
        ui.label(
            RichText::new(t("Page.GeoPath.Section.Findings"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for key in &report.findings {
            ui.label(RichText::new(t(key)).size(12.0).color(CARD_TEXT));
        }
        ui.add_space(12.0);
    }

    ui.label(
        RichText::new(t("Page.GeoPath.Section.Summary"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("geopath_summary")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            ui.label(RichText::new(t("Page.GeoPath.Field.Target")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.target)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.GeoPath.Field.Host")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.host)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            if !report.path_hint.is_empty() {
                ui.label(RichText::new(t("Page.GeoPath.Field.Path")).size(12.0).color(TITLE));
                ui.label(
                    RichText::new(&report.path_hint)
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(CARD_TEXT),
                );
                ui.end_row();
            }
            ui.label(RichText::new(t("Page.GeoPath.Field.Addresses")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.addresses.join(", "))
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
        });

    ui.add_space(12.0);
    ui.label(
        RichText::new(t("Page.GeoPath.Section.Points"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);

    for (idx, point) in report.points.iter().enumerate() {
        ui.add_space(if idx == 0 { 0.0 } else { 8.0 });
        ui.label(
            RichText::new(&point.ip)
                .size(12.0)
                .family(FontFamily::Monospace)
                .color(CARD_TEXT)
                .strong(),
        );
        let coords = if point.latitude.is_empty() && point.longitude.is_empty() {
            String::new()
        } else {
            format!("{}, {}", point.latitude, point.longitude)
        };
        egui::Grid::new(format!("geopath_point_{idx}"))
            .num_columns(2)
            .spacing([16.0, 3.0])
            .show(ui, |ui| {
                for (label, value) in [
                    (t("Page.GeoPath.Field.Country"), point.country.as_str()),
                    (t("Page.GeoPath.Field.Region"), point.region.as_str()),
                    (t("Page.GeoPath.Field.City"), point.city.as_str()),
                    (t("Page.GeoPath.Field.Coordinates"), coords.as_str()),
                    (t("Page.GeoPath.Field.Timezone"), point.timezone.as_str()),
                    (t("Page.GeoPath.Field.Asn"), point.asn.as_str()),
                    (t("Page.GeoPath.Field.AsName"), point.as_name.as_str()),
                    (t("Page.GeoPath.Field.Org"), point.org.as_str()),
                    (t("Page.GeoPath.Field.Isp"), point.isp.as_str()),
                    (t("Page.GeoPath.Field.Source"), point.source.as_str()),
                ] {
                    if value.is_empty() {
                        continue;
                    }
                    ui.label(RichText::new(label).size(12.0).color(TITLE));
                    ui.label(
                        RichText::new(value)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.end_row();
                }
            });
    }
}

fn draw_tech_report(ui: &mut Ui, report: &TechReport) {
    if !report.findings.is_empty() {
        ui.label(
            RichText::new(t("Page.Tech.Section.Findings"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for key in &report.findings {
            ui.label(RichText::new(t(key)).size(12.0).color(CARD_TEXT));
        }
        ui.add_space(12.0);
    }

    ui.label(
        RichText::new(t("Page.Tech.Section.Summary"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("tech_summary")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            ui.label(RichText::new(t("Page.Tech.Field.Target")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.target)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Tech.Field.FinalUrl")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.final_url)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.Tech.Field.Status")).size(12.0).color(TITLE));
            ui.label(RichText::new(report.status.to_string()).size(12.0).color(CARD_TEXT));
            ui.end_row();
            if let Some(title) = report.title.as_ref() {
                ui.label(RichText::new(t("Page.Tech.Field.Title")).size(12.0).color(TITLE));
                ui.label(RichText::new(title).size(12.0).color(CARD_TEXT));
                ui.end_row();
            }
            if let Some(server) = report.server.as_ref() {
                ui.label(RichText::new(t("Page.Tech.Field.Server")).size(12.0).color(TITLE));
                ui.label(
                    RichText::new(server)
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(CARD_TEXT),
                );
                ui.end_row();
            }
            if let Some(pb) = report.powered_by.as_ref() {
                ui.label(RichText::new(t("Page.Tech.Field.PoweredBy")).size(12.0).color(TITLE));
                ui.label(
                    RichText::new(pb)
                        .size(12.0)
                        .family(FontFamily::Monospace)
                        .color(CARD_TEXT),
                );
                ui.end_row();
            }
        });

    if !report.frameworks.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Tech.Section.Frameworks"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(report.frameworks.join(", "))
                .size(12.0)
                .color(CARD_TEXT),
        );
    }

    if !report.generators.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Tech.Section.Generators"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for g in &report.generators {
            ui.label(
                RichText::new(g)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
        }
    }

    if !report.scripts.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Tech.Section.Scripts"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for s in report.scripts.iter().take(60) {
            ui.label(
                RichText::new(s)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
        }
    }

    if !report.styles.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Tech.Section.Styles"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for s in report.styles.iter().take(40) {
            ui.label(
                RichText::new(s)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
        }
    }

    if !report.cookies.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Tech.Section.Cookies"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("tech_cookies")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.Tech.Field.CookieName")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Tech.Field.CookieFlags")).size(11.0).color(TITLE));
                ui.end_row();
                for row in &report.cookies {
                    ui.label(
                        RichText::new(&row.name)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.label(
                        RichText::new(&row.flags)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(TITLE),
                    );
                    ui.end_row();
                }
            });
    }

    if !report.endpoints.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Tech.Section.Endpoints"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for ep in report.endpoints.iter().take(40) {
            ui.label(
                RichText::new(ep)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
        }
    }

    if !report.meta.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.Tech.Section.Meta"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("tech_meta")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.Tech.Field.MetaName")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.Tech.Field.MetaContent")).size(11.0).color(TITLE));
                ui.end_row();
                for row in report.meta.iter().take(40) {
                    ui.label(RichText::new(&row.name).size(12.0).color(CARD_TEXT));
                    ui.label(
                        RichText::new(&row.content)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.end_row();
                }
            });
    }
}

fn draw_docmeta_report(ui: &mut Ui, report: &DocMetaReport) {
    if !report.findings.is_empty() {
        ui.label(
            RichText::new(t("Page.DocMeta.Section.Findings"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for key in &report.findings {
            ui.label(RichText::new(t(key)).size(12.0).color(CARD_TEXT));
        }
        ui.add_space(12.0);
    }

    ui.label(
        RichText::new(t("Page.DocMeta.Section.Summary"))
            .size(13.0)
            .color(CARD_TEXT)
            .strong(),
    );
    ui.add_space(4.0);
    egui::Grid::new("docmeta_summary")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            ui.label(RichText::new(t("Page.DocMeta.Field.Target")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.target)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.DocMeta.Field.FinalUrl")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.final_url)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.DocMeta.Field.Kind")).size(12.0).color(TITLE));
            ui.label(RichText::new(&report.kind).size(12.0).color(CARD_TEXT));
            ui.end_row();
            ui.label(RichText::new(t("Page.DocMeta.Field.ContentType")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(&report.content_type)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
            ui.end_row();
            ui.label(RichText::new(t("Page.DocMeta.Field.Bytes")).size(12.0).color(TITLE));
            ui.label(
                RichText::new(report.bytes.to_string())
                    .size(12.0)
                    .color(CARD_TEXT),
            );
            ui.end_row();
        });

    if !report.fields.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.DocMeta.Section.Fields"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        egui::Grid::new("docmeta_fields")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(RichText::new(t("Page.DocMeta.Field.Key")).size(11.0).color(TITLE));
                ui.label(RichText::new(t("Page.DocMeta.Field.Value")).size(11.0).color(TITLE));
                ui.end_row();
                for row in &report.fields {
                    ui.label(RichText::new(&row.key).size(12.0).color(CARD_TEXT));
                    ui.label(
                        RichText::new(&row.value)
                            .size(12.0)
                            .family(FontFamily::Monospace)
                            .color(CARD_TEXT),
                    );
                    ui.end_row();
                }
            });
    }

    if !report.paths.is_empty() {
        ui.add_space(12.0);
        ui.label(
            RichText::new(t("Page.DocMeta.Section.Paths"))
                .size(13.0)
                .color(CARD_TEXT)
                .strong(),
        );
        ui.add_space(4.0);
        for path in &report.paths {
            ui.label(
                RichText::new(path)
                    .size(12.0)
                    .family(FontFamily::Monospace)
                    .color(CARD_TEXT),
            );
        }
    }
}

fn draw_gitid_kpi_row(ui: &mut Ui, report: &GitIdReport) {
    let width = ui.available_width();
    let gap = 8.0_f32;
    let cell_w = ((width - gap * 3.0) / 4.0).max(80.0);
    let cell_h = 52.0_f32;
    let items = [
        (
            t("Page.GitId.Field.Commits"),
            report.total_commits.to_string(),
        ),
        (
            t("Page.GitId.Field.Authors"),
            report.unique_authors.to_string(),
        ),
        (
            t("Page.GitId.Field.Emails"),
            report.unique_emails.to_string(),
        ),
        (
            t("Page.GitId.Field.Identities"),
            report.unique_identities.to_string(),
        ),
    ];
    ui.horizontal(|ui| {
        for (i, (label, value)) in items.iter().enumerate() {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(cell_w, cell_h), Sense::hover());
            ui.painter().rect(
                rect,
                CornerRadius::ZERO,
                CARD_BG,
                Stroke::new(1.0_f32, BORDER),
                StrokeKind::Inside,
            );
            ui.painter().text(
                Pos2::new(rect.min.x + 10.0, rect.min.y + 8.0),
                egui::Align2::LEFT_TOP,
                *label,
                FontId::new(10.0, FontFamily::Name("Inter".into())),
                TITLE,
            );
            ui.painter().text(
                Pos2::new(rect.min.x + 10.0, rect.max.y - 10.0),
                egui::Align2::LEFT_BOTTOM,
                value,
                FontId::new(18.0, FontFamily::Monospace),
                CARD_TEXT,
            );
            if i + 1 < items.len() {
                ui.add_space(gap);
            }
        }
    });
}

fn draw_alias_section(ui: &mut Ui, title: &str, rows: &[gitid::AliasCluster]) {
    if rows.is_empty() {
        return;
    }
    ui.add_space(12.0);
    ui.label(RichText::new(title).size(13.0).color(CARD_TEXT).strong());
    ui.add_space(4.0);
    for row in rows.iter().take(5) {
        let aliases = row.aliases.join(", ");
        ui.label(
            RichText::new(format!("{} → {} ({})", row.anchor, aliases, row.count))
                .size(12.0)
                .color(CARD_TEXT),
        );
    }
}

fn draw_gitid_email_table(
    ui: &mut Ui,
    title: &str,
    rows: &[gitid::EmailCount],
    total: usize,
) {
    if rows.is_empty() {
        return;
    }
    ui.add_space(8.0);
    ui.label(RichText::new(title).size(12.0).color(CARD_TEXT).strong());
    ui.add_space(4.0);
    for row in rows.iter().take(8) {
        let share = if total > 0 {
            (row.count as f32 / total as f32) * 100.0
        } else {
            0.0
        };
        ui.label(
            RichText::new(format!("{}  {}  {:.1}%", row.email, row.count, share))
                .size(12.0)
                .family(FontFamily::Monospace)
                .color(CARD_TEXT),
        );
    }
}

/// Header-right Export control shared by modules that can export.
fn header_export_clicked(ui: &mut Ui, header: Rect, id: &str, enabled: bool) -> bool {
    if !enabled {
        return false;
    }
    let export_galley = ui.fonts(|f| {
        f.layout_no_wrap(
            t("Action.Export").to_owned(),
            FontId::new(13.0, FontFamily::Name("Inter".into())),
            TITLE,
        )
    });
    let export_w = export_galley.size().x + 8.0;
    let export_rect = Rect::from_min_size(
        Pos2::new(header.max.x - export_w, header.min.y),
        Vec2::new(export_w, header.height()),
    );
    let export = ui.interact(export_rect, ui.id().with(id), Sense::click());
    let export_color = if export.hovered() { CARD_TEXT } else { TITLE };
    ui.painter().text(
        Pos2::new(export_rect.max.x, export_rect.center().y),
        egui::Align2::RIGHT_CENTER,
        t("Action.Export"),
        FontId::new(13.0, FontFamily::Name("Inter".into())),
        export_color,
    );
    export.clicked()
}

fn draw_hour_bars(ui: &mut Ui, hours: &[usize; 24]) {
    let max = hours.iter().copied().max().unwrap_or(1).max(1) as f32;
    let height = 120.0_f32;
    let width = ui.available_width().max(200.0);
    let (rect, _resp) = ui.allocate_exact_size(Vec2::new(width, height + 18.0), Sense::hover());
    let bar_w = (rect.width() / 24.0).max(4.0);
    let painter = ui.painter_at(rect);
    for (hour, count) in hours.iter().enumerate() {
        let h = (*count as f32 / max) * height;
        let x = rect.min.x + hour as f32 * bar_w;
        let bar = Rect::from_min_max(
            Pos2::new(x + 1.0, rect.min.y + (height - h)),
            Pos2::new(x + bar_w - 1.0, rect.min.y + height),
        );
        let fill = if hour < 6 { TOAST_ERR } else { TOAST_OK };
        painter.rect_filled(bar, CornerRadius::ZERO, fill);
        if hour % 3 == 0 {
            painter.text(
                Pos2::new(x + bar_w * 0.5, rect.min.y + height + 2.0),
                egui::Align2::CENTER_TOP,
                format!("{hour:02}"),
                FontId::new(10.0, FontFamily::Monospace),
                TITLE,
            );
        }
    }
}

fn draw_punchcard(ui: &mut Ui, matrix: &[usize]) {
    let max = matrix.iter().copied().max().unwrap_or(1).max(1) as f32;
    let labels = [
        "Page.GitId.Day.Mon",
        "Page.GitId.Day.Tue",
        "Page.GitId.Day.Wed",
        "Page.GitId.Day.Thu",
        "Page.GitId.Day.Fri",
        "Page.GitId.Day.Sat",
        "Page.GitId.Day.Sun",
    ];
    let left = 36.0_f32;
    let top = 16.0_f32;
    let width = ui.available_width().max(200.0);
    let cell_w = ((width - left) / 24.0).max(6.0);
    let cell_h = 18.0_f32;
    let height = top + cell_h * 7.0 + 4.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter_at(rect);

    for hour in 0..24 {
        if hour % 3 == 0 {
            painter.text(
                Pos2::new(rect.min.x + left + hour as f32 * cell_w + cell_w * 0.5, rect.min.y),
                egui::Align2::CENTER_TOP,
                format!("{hour:02}"),
                FontId::new(9.0, FontFamily::Monospace),
                TITLE,
            );
        }
    }

    for day in 0..7 {
        let y = rect.min.y + top + day as f32 * cell_h + cell_h * 0.5;
        painter.text(
            Pos2::new(rect.min.x + 2.0, y),
            egui::Align2::LEFT_CENTER,
            t(labels[day]),
            FontId::new(10.0, FontFamily::Name("Inter".into())),
            TITLE,
        );
        for hour in 0..24 {
            let idx = day * 24 + hour;
            let count = matrix.get(idx).copied().unwrap_or(0);
            let cx = rect.min.x + left + hour as f32 * cell_w + cell_w * 0.5;
            if count == 0 {
                painter.circle_filled(Pos2::new(cx, y), 1.2, BORDER);
            } else {
                let tnorm = count as f32 / max;
                let radius = 2.0 + tnorm * 5.5;
                let fill = if hour < 6 { TOAST_ERR } else { TOAST_OK };
                let alpha = (0.35 + tnorm * 0.65).clamp(0.2, 1.0);
                painter.circle_filled(Pos2::new(cx, y), radius, with_alpha(fill, alpha));
            }
        }
    }
}
