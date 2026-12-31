use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexcab_daemon::services::{ServiceError, ServiceLayout, ServiceRegistry};

fn definition(id: &str, route: &str) -> String {
    format!(
        "[[entries]]\nid = {id:?}\nendpoint_type = \"http_path\"\nendpoint = {route:?}\nupstream = \"http://127.0.0.1:8080/\"\n"
    )
}

fn service_root() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("services");
    make_dir(&root);
    (temp, root)
}

fn make_dir(path: &Path) {
    use nexcab_platform::paths::{DirectoryPolicy, ensure_directory};
    ensure_directory(path, DirectoryPolicy::NotGroupOrWorldWritable).unwrap();
}

fn open(path: &Path) -> ServiceRegistry {
    ServiceRegistry::open_with_layout(path, 8, ServiceLayout::Tree)
        .expect("open service tree")
        .0
}

#[test]
fn tree_group_paths_are_exact_and_survive_reload_and_restart() {
    let (_temp, root) = service_root();
    let web = definition("Web_api-1.2", "/web/");
    let nested = definition("Nested", "/nested/");
    let lab = format!("name = \"Lab\"\n{}", definition("Lab", "/lab/"));
    let registry = open(&root);
    registry.add_group("models", &web).unwrap();
    registry.add_group("models/api", &nested).unwrap();
    registry.add_group("lab/deep/api", &lab).unwrap();
    fs::write(root.join("models/readme.md"), "ignore").unwrap();
    fs::write(root.join("lab/.nexcab-try.tmp"), "ignore").unwrap();

    let snapshot = registry.current_snapshot();
    let groups = snapshot
        .groups()
        .iter()
        .map(|group| (group.group_id.as_str(), group.name.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        groups,
        [
            ("lab/deep/api", "Lab"),
            ("models", "models"),
            ("models/api", "models/api"),
        ]
    );
    assert!(snapshot.group("api").is_none());
    assert!(snapshot.group("Lab").is_none());
    assert!(snapshot.group("Models/api").is_none());
    assert_eq!(
        snapshot.match_http("/nested/foo").unwrap().group.group_id,
        "models/api"
    );

    registry.set_enabled("models/api", false).unwrap();
    assert!(
        registry
            .current_snapshot()
            .match_http("/nested/foo")
            .is_none()
    );
    assert_eq!(fs::read_to_string(root.join("models.toml")).unwrap(), web);
    registry.set_enabled("models/api", true).unwrap();
    registry
        .update_group("models/api", &definition("Nested", "/updated/"))
        .unwrap();
    registry.remove_group("models").unwrap();
    assert!(root.join("models").is_dir());
    assert!(root.join("models/api.toml").is_file());
    assert!(!root.join("models.toml").exists());

    fs::rename(root.join("models/api.toml"), root.join("lab/api.toml")).unwrap();
    registry.reload().unwrap();
    drop(registry);
    let registry = open(&root);
    let snapshot = registry.current_snapshot();
    assert!(snapshot.group("models/api").is_none());
    assert_eq!(
        snapshot.match_http("/updated/foo").unwrap().group.group_id,
        "lab/api"
    );
    registry.remove_group("lab/deep/api").unwrap();
    assert!(root.join("lab/deep").is_dir());
}

#[test]
fn flat_layout_preserves_legacy_ids_and_skips_nested_files_until_opt_in() {
    let (_temp, root) = service_root();
    make_dir(&root.join("models"));
    let path = root.join("models/web.toml");
    fs::write(&path, "unparseable fixture").unwrap();
    let legacy = definition("legacy?id:api", "/legacy/");
    let legacy_path = root.join("web.toml");
    fs::write(&legacy_path, &legacy).unwrap();

    let (flat, _) = ServiceRegistry::open(&root, 8).unwrap();
    assert_eq!(
        flat.current_snapshot().group("web").unwrap().entries[0].entry_id,
        "legacy?id:api"
    );
    assert!(flat.current_snapshot().group("models/web").is_none());
    assert!(matches!(
        flat.add_group("models/new", &definition("new", "/new/")),
        Err(ServiceError::InvalidGroupId { .. })
    ));
    flat.reload().unwrap();
    assert!(ServiceRegistry::open_with_layout(&root, 8, ServiceLayout::Tree).is_err());
    assert_eq!(fs::read_to_string(&legacy_path).unwrap(), legacy);
    assert_eq!(fs::read_to_string(&path).unwrap(), "unparseable fixture");

    fs::write(&legacy_path, definition("legacy-id", "/legacy/")).unwrap();
    fs::write(&path, definition("models-web", "/models/")).unwrap();
    assert!(open(&root).current_snapshot().group("models/web").is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn flat_changes_preserve_unmanaged_uppercase_extension() {
    let (_temp, root) = service_root();
    let managed = root.join("web.toml");
    let unmanaged = root.join("web.TOML");
    let original = definition("web", "/original/");
    let updated = definition("web", "/updated/");
    fs::write(&managed, &original).unwrap();
    fs::write(&unmanaged, "unmanaged data").unwrap();

    let (registry, _) = ServiceRegistry::open(&root, 8).unwrap();
    registry.set_enabled("web", false).unwrap();
    assert!(
        registry
            .current_snapshot()
            .match_http("/original/")
            .is_none()
    );
    registry.set_enabled("web", true).unwrap();
    assert!(
        registry
            .current_snapshot()
            .match_http("/original/")
            .is_some()
    );
    registry.update_group("web", &updated).unwrap();
    assert_eq!(fs::read_to_string(&managed).unwrap(), updated);
    registry.remove_group("web").unwrap();
    assert!(!managed.exists());
    registry.add_group("web", &original).unwrap();
    assert_eq!(fs::read_to_string(&managed).unwrap(), original);
    assert_eq!(fs::read_to_string(&unmanaged).unwrap(), "unmanaged data");
    assert!(matches!(
        ServiceRegistry::open_with_layout(&root, 8, ServiceLayout::Tree),
        Err(ServiceError::Conflict { .. })
    ));
}

#[test]
fn tree_validation_preserves_existing_files_and_versions() {
    let (_temp, root) = service_root();
    let registry = open(&root);
    let web = definition("web", "/web/");
    registry.add_group("Model/web", &web).unwrap();
    registry
        .add_group("Model/uppercase", &definition("WEB", "/uppercase/"))
        .unwrap();
    let before = registry.current_snapshot();

    for id in [
        "",
        "a/b",
        "a:b",
        "a?b",
        "a#b",
        "a%2Fb",
        "a b",
        "a\n",
        "_a",
        ".a",
        "-a",
        "本机",
        &"x".repeat(129),
    ] {
        let result = registry.update_group("Model/web", &definition(id, "/unused/"));
        assert!(
            matches!(
                result,
                Err(ServiceError::InvalidConfig { .. } | ServiceError::Validation { .. })
            ),
            "{id:?} returned {result:?}"
        );
    }
    for group in [
        "/abs",
        "c:/abs",
        "a\\b",
        "a//b",
        "a/../b",
        "a.toml/b",
        "a/nul.v1/b",
        "a/.",
        "a/x.",
        &format!("a/{}", "x".repeat(249)),
    ] {
        assert!(
            matches!(
                registry.add_group(group, &definition("good", "/good/")),
                Err(ServiceError::InvalidGroupId { .. })
            ),
            "accepted {group}"
        );
    }
    for (group, file) in [
        ("model/conflict", definition("other", "/different/")),
        ("Model/WEB", definition("other", "/different/")),
        ("other/dup", definition("web", "/not-web/")),
        ("other/match", definition("other", "/web/sub/")),
    ] {
        assert!(
            matches!(
                registry.add_group(group, &file),
                Err(ServiceError::Conflict { .. })
            ),
            "accepted {group}"
        );
    }
    assert!(!root.join("other").exists());
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));
    assert_eq!(
        fs::read_to_string(root.join("Model/web.toml")).unwrap(),
        web
    );

    let loose = root.join("Model/loose.toml");
    let valid = definition("loose", "/loose/");
    fs::write(&loose, &valid).unwrap();
    assert!(matches!(
        registry.add_group("Model/loose", &definition("other", "/other/")),
        Err(ServiceError::GroupExists { .. })
    ));
    assert_eq!(fs::read_to_string(&loose).unwrap(), valid);
    registry
        .add_group(
            "Model/boundary",
            &definition(&"x".repeat(128), "/boundary/"),
        )
        .unwrap();
}

#[test]
fn nested_external_edits_and_file_replacements_require_reload() {
    let (_temp, root) = service_root();
    let registry = open(&root);
    let content = definition("test", "/test/");
    registry.add_group("a/b", &content).unwrap();
    let before = registry.current_snapshot();
    let file = root.join("a/b.toml");
    let changed = definition("test", "/edited/");
    fs::write(&file, &changed).unwrap();
    assert!(matches!(
        registry.set_enabled("a/b", false),
        Err(ServiceError::ReloadRequired { .. })
    ));
    assert_eq!(fs::read_to_string(&file).unwrap(), changed);
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));

    registry.reload().unwrap();
    let before = registry.current_snapshot();
    let original = root.join("a/old.tmp");
    fs::rename(&file, &original).unwrap();
    fs::write(&file, &changed).unwrap();
    assert!(matches!(
        registry.remove_group("a/b"),
        Err(ServiceError::ReloadRequired { .. })
    ));
    assert_eq!(fs::read_to_string(&file).unwrap(), changed);
    assert_eq!(fs::read_to_string(&original).unwrap(), changed);
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));

    registry.reload().unwrap();
    fs::write(root.join("a/bad.toml"), "broken").unwrap();
    let before = registry.current_snapshot();
    assert!(registry.reload().is_err());
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));
}

#[cfg(target_os = "linux")]
#[test]
fn tree_rejects_case_collisions_links_and_replaced_parents() {
    use std::os::unix::fs::symlink;

    let (_temp, root) = service_root();
    let outside = tempfile::tempdir().unwrap();
    let registry = open(&root);
    let old = definition("old", "/old/");
    registry.add_group("llm/api", &old).unwrap();
    let before = registry.current_snapshot();
    make_dir(&root.join("LLM"));
    assert!(matches!(
        registry.reload(),
        Err(ServiceError::Conflict { .. })
    ));
    fs::remove_dir(root.join("LLM")).unwrap();
    make_dir(&root.join("dir.TOML"));
    assert!(matches!(
        registry.reload(),
        Err(ServiceError::InvalidGroupId { .. })
    ));
    fs::remove_dir(root.join("dir.TOML")).unwrap();

    fs::rename(root.join("llm"), root.join("old")).unwrap();
    fs::write(outside.path().join("api.toml"), &old).unwrap();
    symlink(outside.path(), root.join("llm")).unwrap();
    assert!(registry.reload().is_err());
    assert!(
        registry
            .update_group("llm/api", &definition("new", "/new/"))
            .is_err()
    );
    assert!(
        registry
            .add_group("llm/new", &definition("new", "/new/"))
            .is_err()
    );
    assert!(registry.remove_group("llm/api").is_err());
    assert_eq!(
        fs::read_to_string(outside.path().join("api.toml")).unwrap(),
        old
    );
    assert!(!outside.path().join("new.toml").exists());
    fs::remove_file(root.join("llm")).unwrap();

    make_dir(&root.join("llm"));
    fs::write(root.join("llm/api.toml"), &old).unwrap();
    assert!(matches!(
        registry.set_enabled("llm/api", false),
        Err(ServiceError::ReloadRequired { .. })
    ));
    fs::remove_file(root.join("llm/api.toml")).unwrap();
    symlink(outside.path().join("api.toml"), root.join("llm/api.toml")).unwrap();
    assert!(registry.reload().is_err());
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));
}

#[test]
fn runtime_templates_opt_in_only_for_a_new_service_directory() {
    use nexcab_daemon::runtime::DaemonRuntime;

    let temp = tempfile::tempdir().unwrap();
    let new_home = temp.path().join("new-home");
    let mut fresh = DaemonRuntime::initialize(Some(&new_home)).unwrap();
    assert_eq!(fresh.config().service_layout, ServiceLayout::Tree);
    assert!(
        fs::read_to_string(new_home.join("config.toml"))
            .unwrap()
            .contains("service_layout = \"tree\"")
    );
    fresh.shutdown().unwrap();

    let legacy_home = temp.path().join("legacy-home");
    let nested_dir = legacy_home.join("services/old");
    for dir in [&legacy_home, &legacy_home.join("services"), &nested_dir] {
        make_dir(dir);
    }
    fs::write(
        nested_dir.join("legacy.toml"),
        definition("legacy", "/legacy/"),
    )
    .unwrap();
    let mut legacy = DaemonRuntime::initialize(Some(&legacy_home)).unwrap();
    assert_eq!(legacy.config().service_layout, ServiceLayout::Flat);
    assert!(legacy.services().current_snapshot().groups().is_empty());
    legacy.shutdown().unwrap();
    // Removing a config from an existing database must also choose flat.
    fs::remove_file(legacy_home.join("config.toml")).unwrap();
    let mut old = DaemonRuntime::initialize(Some(&legacy_home)).unwrap();
    assert_eq!(old.config().service_layout, ServiceLayout::Flat);
    assert!(old.services().current_snapshot().groups().is_empty());
    old.shutdown().unwrap();

    fs::write(
        legacy_home.join("config.toml"),
        "[daemon]\nservice_layout = \"tree\"\n",
    )
    .unwrap();
    let mut enabled = DaemonRuntime::initialize(Some(&legacy_home)).unwrap();
    assert!(
        enabled
            .services()
            .current_snapshot()
            .group("old/legacy")
            .is_some()
    );
    enabled.shutdown().unwrap();
}
