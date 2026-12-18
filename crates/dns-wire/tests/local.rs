use fenrir_dns_wire::{LocalData, LocalRecord, NameBuf, QueryView, write_local};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RecordType},
};
#[test]
fn local_address_and_name_rdata_are_valid_dns() {
    let mut m = Message::new(
        12,
        hickory_proto::op::MessageType::Query,
        hickory_proto::op::OpCode::Query,
    );
    m.add_query(Query::query(
        Name::from_ascii("Alias.Test").unwrap(),
        RecordType::A,
    ));
    let bytes = m.to_vec().unwrap();
    let q = QueryView::parse(&bytes).unwrap();
    let alias = NameBuf::from_text("alias.test").unwrap();
    let target = NameBuf::from_text("host.test").unwrap();
    let records = vec![
        LocalRecord {
            name: alias,
            data: LocalData::Cname(target.clone()),
            ttl: 60,
        },
        LocalRecord {
            name: target,
            data: LocalData::Address("192.0.2.1".parse().unwrap()),
            ttl: 30,
        },
    ];
    let mut out = Vec::with_capacity(4096);
    assert!(write_local(&q, &records, 1232, &mut out));
    let reply = Message::from_vec(&out).unwrap();
    assert_eq!(reply.answers.len(), 2);
    assert!(reply.authoritative);
    assert!(!reply.authentic_data);
    assert_eq!(reply.answers[0].ttl, 60);
    assert_eq!(reply.answers[1].ttl, 30);
    assert!(write_local(&q, &[], 1232, &mut out));
    assert_eq!(Message::from_vec(&out).unwrap().answers.len(), 0);
    assert!(!write_local(
        &q,
        &vec![records[0].clone(); 33],
        1232,
        &mut out
    ));
}
