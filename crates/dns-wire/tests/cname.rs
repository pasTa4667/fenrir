use fenrir_dns_wire::{NameBuf, ParseError, cname_chain};
use hickory_proto::{
    op::{Message, OpCode, Query},
    rr::{Name, RData, Record, RecordType, rdata::CNAME},
};
#[test]
fn bounded_chain_conflicts_and_rdata_lengths_are_enforced() {
    let origin = NameBuf::from_text("n0.test").unwrap();
    let mut m = Message::response(1, OpCode::Query);
    m.add_query(Query::query(
        Name::from_ascii("n0.test").unwrap(),
        RecordType::A,
    ));
    for n in 0..17 {
        m.add_answer(Record::from_rdata(
            Name::from_ascii(format!("n{n}.test")).unwrap(),
            60,
            RData::CNAME(CNAME(Name::from_ascii(format!("n{}.test", n + 1)).unwrap())),
        ));
    }
    assert!(matches!(
        cname_chain(&m.to_vec().unwrap(), &origin),
        Err(ParseError::MalformedCname)
    ));
    let mut m = Message::response(1, OpCode::Query);
    m.add_query(Query::query(
        Name::from_ascii("n0.test").unwrap(),
        RecordType::A,
    ));
    for target in ["one.test", "two.test"] {
        m.add_answer(Record::from_rdata(
            Name::from_ascii("n0.test").unwrap(),
            60,
            RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
        ));
    }
    assert!(matches!(
        cname_chain(&m.to_vec().unwrap(), &origin),
        Err(ParseError::MalformedCname)
    ));
    let query_wire = m.to_vec().unwrap();
    let q = fenrir_dns_wire::QueryView::parse(&query_wire).unwrap();
    let rr = fenrir_dns_wire::LocalRecord {
        name: origin.clone(),
        data: fenrir_dns_wire::LocalData::Cname(NameBuf::from_text("one.test").unwrap()),
        ttl: 60,
    };
    let mut wire = Vec::new();
    assert!(fenrir_dns_wire::write_local(&q, &[rr], 1232, &mut wire));
    let mut offsets = Vec::new();
    fenrir_dns_wire::walk_reply(&wire, &mut offsets).unwrap();
    let at = usize::from(*offsets.first().unwrap()) + 4;
    let length = u16::from_be_bytes(wire.get(at..at + 2).unwrap().try_into().unwrap());
    wire.get_mut(at..at + 2)
        .unwrap()
        .copy_from_slice(&(length + 1).to_be_bytes());
    wire.push(0);
    assert!(matches!(
        cname_chain(&wire, &origin),
        Err(ParseError::MalformedCname)
    ));
}
#[test]
fn follows_only_reachable_names_and_rejects_cycles() {
    let a = Name::from_ascii("a.test").unwrap();
    let b = Name::from_ascii("b.test").unwrap();
    let mut m = Message::response(1, OpCode::Query);
    m.add_query(Query::query(a.clone(), RecordType::A));
    m.add_answer(Record::from_rdata(
        Name::from_ascii("unrelated.test").unwrap(),
        60,
        RData::CNAME(CNAME(Name::from_ascii("blocked.test").unwrap())),
    ));
    m.add_answer(Record::from_rdata(
        a.clone(),
        60,
        RData::CNAME(CNAME(b.clone())),
    ));
    let origin = NameBuf::from_text("a.test").unwrap();
    let chain = cname_chain(&m.to_vec().unwrap(), &origin).unwrap();
    assert_eq!(
        chain.iter().map(|n| n.as_str()).collect::<Vec<_>>(),
        ["b.test"]
    );
    m.add_answer(Record::from_rdata(b, 60, RData::CNAME(CNAME(a))));
    assert!(matches!(
        cname_chain(&m.to_vec().unwrap(), &origin),
        Err(ParseError::MalformedCname)
    ));
}
