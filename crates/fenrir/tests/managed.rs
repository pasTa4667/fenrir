use fenrir::{Config, open_managed};
#[test]
fn old_config_seeds_once_and_managed_changes_survive_restart() {
    let dir = std::env::temp_dir().join(format!("fenrir-managed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut config = Config::from_toml("[blocking]\ndeny=['first.test']").unwrap();
    config.storage.data_dir = dir.clone();
    let startup = open_managed(&config).unwrap();
    assert_eq!(startup.state.domains.len(), 1);
    let mut edited = startup.state.clone();
    edited.domains[0].name = "edited.test".into();
    startup
        .writer
        .replace(edited, false)
        .unwrap()
        .blocking_recv()
        .unwrap()
        .unwrap();
    startup.writer.shutdown().unwrap();
    drop(startup.lock);
    let startup = open_managed(&config).unwrap();
    assert_eq!(startup.state.domains[0].name, "edited.test");
    assert!(open_managed(&config).is_err());
    startup.writer.shutdown().unwrap();
    drop(startup.lock);
    std::fs::remove_dir_all(dir).unwrap();
}
