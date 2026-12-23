use walnut_dns::ZoneInfo as _;
use walnut_dns::catalog::CatalogManager;
use walnut_dns::catalog::CatalogStore;
use walnut_dns::database::SqliteStore;
use walnut_proto::rr::rdata;
use walnut_proto::rr::{Name, NameExt, Record, Zone, ZoneType};

mod support;
use support::subscribe;

fn soa(primary: Name, email: Name) -> rdata::SOA {
    rdata::SOA::new(primary, email, 0, 60, 60, 60, 60)
}

fn example_zone(name: &str) -> Zone {
    let origin: Name = name.parse().unwrap();
    let email = Name::parse_soa_email(format!("admin@{name}")).unwrap();

    Zone::empty(
        origin.clone(),
        Record::from_rdata(
            origin.clone(),
            60.into(),
            soa(origin.clone(), email.clone()),
        ),
        ZoneType::Primary,
        false,
    )
}

#[tokio::test]
async fn upsert_one() {
    subscribe();
    let catalog = SqliteStore::new_in_memory().await.unwrap();

    let example = example_zone("example.com.");

    catalog
        .upsert(example.origin().clone(), &[&example])
        .await
        .unwrap();

    let zone = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(zone.records().count(), 1);
}

#[tokio::test]
async fn upsert_multiple() {
    subscribe();
    let catalog = SqliteStore::new_in_memory().await.unwrap();

    let example1 = example_zone("example.com.");
    let example2 = example_zone("example.com.");
    let example3 = example_zone("example.com.");

    catalog
        .upsert(example1.origin().clone(), &[&example1, &example2])
        .await
        .unwrap();

    let zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(zones.len(), 2, "Two initial zones");

    catalog
        .upsert(example3.origin().clone(), &[&example3])
        .await
        .unwrap();

    let zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(zones.len(), 1, "Expected upsert to replace zones");
}

#[tokio::test]
async fn find_heirarchical_name() {
    subscribe();
    let catalog = SqliteStore::new_in_memory().await.unwrap();

    let example1 = example_zone("example.com.");
    let example2 = example_zone("example.com.");

    catalog
        .upsert(example1.origin().clone(), &[&example1, &example2])
        .await
        .unwrap();

    let zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(zones.len(), 2);
}

#[tokio::test]
async fn remove_name() {
    subscribe();
    let catalog = SqliteStore::new_in_memory().await.unwrap();

    let example1 = example_zone("example.com.");
    let example2 = example_zone("example.com.");

    catalog
        .upsert(example1.origin().clone(), &[&example1, &example2])
        .await
        .unwrap();

    let zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(zones.len(), 2);

    catalog
        .remove(&"example.com.".parse().unwrap())
        .await
        .unwrap();

    assert!(
        catalog
            .find(&"www.example.com.".parse().unwrap())
            .await
            .unwrap()
            .is_none()
    )
}

#[tokio::test]
async fn get_insert_delete() {
    subscribe();
    let catalog = SqliteStore::new_in_memory().await.unwrap();

    let example1 = example_zone("example.com.");
    let example2 = example_zone("example.com.");

    catalog
        .upsert(example1.origin().clone(), &[&example1, &example2])
        .await
        .unwrap();

    let zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(zones.len(), 2);

    let zone_id = zones[0].id();
    let zone = catalog.get(zone_id).await.unwrap().unwrap();

    catalog.delete(zone_id).await.unwrap();

    let mut zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(zones.len(), 1);
    let example1 = zones.pop().unwrap();

    let example3 = example_zone("example.com.");

    assert_eq!(catalog.insert(&zone).await.unwrap(), 1);
    assert_eq!(catalog.insert(&example3).await.unwrap(), 1);

    let zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(zones.len(), 3);

    // Already exists in the database, gets upserted.
    assert_eq!(catalog.insert(&example1).await.unwrap(), 1);

    let zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(zones.len(), 3);
}

#[tokio::test]
async fn read_zone_to_db() {
    subscribe();
    let catalog = SqliteStore::new_in_memory().await.unwrap();
    let zone = Zone::read_from_file(
        Name::root(),
        concat!(env!("CARGO_MANIFEST_DIR"), "/../zones/root.zone"),
        ZoneType::External,
    )
    .unwrap();
    catalog.insert(&zone).await.unwrap();

    let zones = catalog
        .find(&"www.example.com.".parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(zones.len(), 1);
    assert!(zones[0].name().is_root());
}

/// Add a table which references zones, to see whether a zone's row survives.
async fn reference_zones(store: &SqliteStore) {
    let connection = store.connection().await.unwrap();
    connection
        .execute_batch(
            "CREATE TABLE reference (zone_id STRING REFERENCES zone (id) ON DELETE CASCADE);
             INSERT INTO reference SELECT id FROM zone;",
        )
        .unwrap();
}

async fn references(store: &SqliteStore) -> i64 {
    let connection = store.connection().await.unwrap();
    connection
        .query_row("SELECT count(*) FROM reference", [], |row| row.get(0))
        .unwrap()
}

async fn ids(store: &SqliteStore, name: &Name) -> Vec<walnut_proto::rr::ZoneID> {
    store
        .find(name)
        .await
        .unwrap()
        .unwrap_or_default()
        .iter()
        .map(Zone::id)
        .collect()
}

#[tokio::test]
async fn upsert_keeps_referenced_zones() {
    subscribe();
    let catalog = SqliteStore::new_in_memory().await.unwrap();
    let first = example_zone("example.com.");
    let name = first.origin().clone();
    catalog.upsert(name.clone(), &[&first]).await.unwrap();
    reference_zones(&catalog).await;

    catalog.upsert(name.clone(), &[&first]).await.unwrap();
    assert_eq!(references(&catalog).await, 1, "row was replaced");

    // A new zone ahead of an existing one is found first.
    let second = example_zone("example.com.");
    catalog
        .upsert(name.clone(), &[&second, &first])
        .await
        .unwrap();
    assert_eq!(ids(&catalog, &name).await, [second.id(), first.id()]);
    assert_eq!(references(&catalog).await, 1);

    catalog.upsert(name.clone(), &[&second]).await.unwrap();
    assert_eq!(ids(&catalog, &name).await, [second.id()]);
    assert_eq!(references(&catalog).await, 0, "dropped zone was kept");
}

#[tokio::test]
async fn load_replaces_zone_of_the_same_name() {
    subscribe();
    let catalog = SqliteStore::new_in_memory().await.unwrap();
    let first = example_zone("example.com.");
    let name = first.origin().clone();
    assert_eq!(catalog.load(first.clone()).await.unwrap(), first.id());
    reference_zones(&catalog).await;

    // As left behind by loading twice before `load` replaced zones.
    catalog.insert(&example_zone("example.com.")).await.unwrap();
    assert_eq!(ids(&catalog, &name).await.len(), 2);

    let mut reloaded = example_zone("EXAMPLE.com.");
    reloaded.set_allow_axfr(true);
    assert_eq!(catalog.load(reloaded).await.unwrap(), first.id());

    let zones = catalog.find(&name).await.unwrap().unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].id(), first.id());
    assert!(zones[0].allow_axfr());
    assert_eq!(zones[0].records().count(), 1);
    assert_eq!(references(&catalog).await, 1);
}
