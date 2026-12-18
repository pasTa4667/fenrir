use fenrir_query_log::HeavyHitters;
#[test]
fn bounded_space_saving_tracks_heavy_names_and_error() {
    let mut sketch = HeavyHitters::new(2).unwrap();
    for _ in 0..100 {
        sketch.record("heavy".to_owned());
    }
    for i in 0..50 {
        sketch.record(format!("unique{i}"));
    }
    let top = sketch.top();
    assert_eq!(top.len(), 2);
    assert_eq!(top[0].0, "heavy");
    assert_eq!((top[0].1, top[0].2), (100, 0));
    assert_eq!(top[1].1, 50);
    assert_eq!(top[1].2, 49);
    assert!(HeavyHitters::<String>::new(0).is_err());
}
