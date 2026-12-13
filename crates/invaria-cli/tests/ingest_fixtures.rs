use std::path::Path;

use invaria_cli::ingest::graph::{EntityIndex, RouteNormalizer};
use invaria_cli::ingest::ingest_trace_path;

#[test]
fn har_and_playwright_produce_identical_exchanges_and_entity_graph() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let har_path = fixtures.join("sample.har");
    let zip_path = fixtures.join("sample-playwright-trace.zip");

    let har_exchanges =
        ingest_trace_path(&har_path, None).expect("HAR fixture should ingest cleanly");
    let zip_exchanges =
        ingest_trace_path(&zip_path, None).expect("Playwright zip fixture should ingest cleanly");

    assert_eq!(har_exchanges.len(), 2);
    assert_eq!(har_exchanges, zip_exchanges);

    assert_eq!(har_exchanges[0].method, "GET");
    assert_eq!(har_exchanges[0].normalized_path, "/api/invoices/{uuid}");
    assert_eq!(har_exchanges[1].normalized_path, "/api/orders");

    let normalizer = RouteNormalizer::new().expect("normalizer compiles");
    let graph = EntityIndex::from_exchanges(&har_exchanges, &normalizer);

    let order_occs = graph
        .get("ord-4242")
        .expect("nested order_id should be extracted");
    assert_eq!(order_occs[0].field, "order_id");
    assert_eq!(order_occs[0].producer_index, 1);

    assert!(
        graph.get("550e8400-e29b-41d4-a716-446655440000").is_some(),
        "UUID from response body should be indexed"
    );
}
