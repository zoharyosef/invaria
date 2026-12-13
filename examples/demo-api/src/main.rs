use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

const TENANT_A_TOKEN: &str = "demo-token-tenant-a";
const TENANT_B_TOKEN: &str = "demo-token-tenant-b";

#[derive(Debug, Parser)]
#[command(
    name = "demo-api",
    about = "Self-contained vulnerable/patched Axum demo API for invaria"
)]
struct Args {
    /// TCP port to listen on (0 binds an ephemeral port).
    #[arg(long, default_value_t = 4000)]
    port: u16,

    /// Enable security patches for all 3 demo vulnerabilities.
    #[arg(long)]
    patched: bool,
}

#[derive(Clone, Serialize)]
struct Invoice {
    id: &'static str,
    tenant_id: &'static str,
    amount_cents: u64,
    notes: &'static str,
}

#[derive(Clone, PartialEq, Eq)]
enum OrderStatus {
    Pending,
    Paid,
    Fulfilled,
}

#[derive(Clone)]
struct Order {
    id: String,
    tenant_id: String,
    status: OrderStatus,
}

#[derive(Deserialize)]
struct CreateOrderRequest {
    #[serde(default = "default_sku")]
    sku: String,
}

fn default_sku() -> String {
    "pro-annual".to_string()
}

#[derive(Deserialize)]
struct RedeemCouponRequest {
    code: String,
}

#[derive(Clone)]
struct AppState {
    patched: bool,
    invoices: Arc<HashMap<&'static str, Invoice>>,
    orders: Arc<Mutex<HashMap<String, Order>>>,
    next_order_id: Arc<AtomicU64>,
    coupon_used_racy: Arc<AtomicBool>,
    coupon_used_locked: Arc<Mutex<bool>>,
}

fn authenticate(headers: &HeaderMap) -> Option<&'static str> {
    let auth = headers.get("authorization")?.to_str().ok()?.trim();
    let token = auth.strip_prefix("Bearer ")?.trim();
    match token {
        TENANT_A_TOKEN => Some("tenant_a"),
        TENANT_B_TOKEN => Some("tenant_b"),
        _ => None,
    }
}

async fn health() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

/// Bug 1 (BOLA/IDOR): verifies auth token, but forgets tenant ownership check unless `--patched`.
async fn get_invoice(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    let Some(caller_tenant) = authenticate(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid bearer token" })),
        );
    };

    let Some(invoice) = state.invoices.get(id.as_str()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "invoice not found" })),
        );
    };

    if state.patched && invoice.tenant_id != caller_tenant {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "forbidden: invoice belongs to another tenant" })),
        );
    }

    (StatusCode::OK, Json(json!(invoice)))
}

async fn create_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateOrderRequest>,
) -> (StatusCode, Json<Value>) {
    let Some(caller_tenant) = authenticate(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid bearer token" })),
        );
    };

    let seq = state.next_order_id.fetch_add(1, Ordering::SeqCst);
    let order_id = format!("ord-{seq}");
    let order = Order {
        id: order_id.clone(),
        tenant_id: caller_tenant.to_string(),
        status: OrderStatus::Pending,
    };
    state.orders.lock().await.insert(order_id.clone(), order);

    (
        StatusCode::CREATED,
        Json(json!({
            "id": order_id,
            "sku": payload.sku,
            "status": "Pending"
        })),
    )
}

async fn pay_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    let Some(caller_tenant) = authenticate(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid bearer token" })),
        );
    };

    let mut orders = state.orders.lock().await;
    let Some(order) = orders.get_mut(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "order not found" })),
        );
    };
    if order.tenant_id != caller_tenant {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" })));
    }

    order.status = OrderStatus::Paid;
    (
        StatusCode::OK,
        Json(json!({ "id": order.id, "status": "Paid" })),
    )
}

/// Bug 2 (Step-Skipping): skips `status == Paid` check unless `--patched`.
async fn fulfill_order(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> (StatusCode, Json<Value>) {
    let Some(caller_tenant) = authenticate(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid bearer token" })),
        );
    };

    let mut orders = state.orders.lock().await;
    let Some(order) = orders.get_mut(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "order not found" })),
        );
    };
    if order.tenant_id != caller_tenant {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" })));
    }

    if state.patched && order.status != OrderStatus::Paid {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "order payment must be confirmed before fulfillment" })),
        );
    }

    order.status = OrderStatus::Fulfilled;
    (
        StatusCode::OK,
        Json(json!({ "id": order.id, "status": "Fulfilled" })),
    )
}

/// Bug 3 (Race Condition): non-transactional sleep window unless `--patched` holds mutex.
async fn redeem_coupon(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RedeemCouponRequest>,
) -> (StatusCode, Json<Value>) {
    if authenticate(&headers).is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid bearer token" })),
        );
    }

    if payload.code != "WELCOME50" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unknown coupon code" })),
        );
    }

    if state.patched {
        let mut used = state.coupon_used_locked.lock().await;
        if *used {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "coupon already redeemed" })),
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        *used = true;
        return (
            StatusCode::OK,
            Json(json!({ "redeemed": true, "code": payload.code })),
        );
    }

    if state.coupon_used_racy.load(Ordering::SeqCst) {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "coupon already redeemed" })),
        );
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    state.coupon_used_racy.store(true, Ordering::SeqCst);
    (
        StatusCode::OK,
        Json(json!({ "redeemed": true, "code": payload.code })),
    )
}

async fn run_server(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let mut invoices = HashMap::new();
    invoices.insert(
        "inv-101",
        Invoice {
            id: "inv-101",
            tenant_id: "tenant_a",
            amount_cents: 49900,
            notes: "Enterprise renewal - CANARY_TENANT_A_9941",
        },
    );
    invoices.insert(
        "inv-202",
        Invoice {
            id: "inv-202",
            tenant_id: "tenant_b",
            amount_cents: 12000,
            notes: "Standard monthly plan",
        },
    );

    let state = AppState {
        patched: args.patched,
        invoices: Arc::new(invoices),
        orders: Arc::new(Mutex::new(HashMap::new())),
        next_order_id: Arc::new(AtomicU64::new(1)),
        coupon_used_racy: Arc::new(AtomicBool::new(false)),
        coupon_used_locked: Arc::new(Mutex::new(false)),
    };

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/invoices/{id}", get(get_invoice))
        .route("/api/orders", post(create_order))
        .route("/api/orders/{id}/pay", post(pay_order))
        .route("/api/orders/{id}/fulfill", post(fulfill_order))
        .route("/api/coupons/redeem", post(redeem_coupon))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", args.port)).await?;
    let addr = listener.local_addr()?;
    println!(
        "demo-api listening on http://{addr} (patched={})",
        args.patched
    );

    axum::serve(listener, app).await?;
    Ok(())
}

fn main() -> ExitCode {
    let args = Args::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to initialize async runtime: {err}");
            return ExitCode::from(2);
        }
    };

    if let Err(err) = runtime.block_on(run_server(args)) {
        eprintln!("demo-api error: {err}");
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}
