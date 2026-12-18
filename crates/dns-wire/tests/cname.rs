use fenrir_dns_wire::{NameBuf, ParseError, cname_chain};
use hickory_proto::{
    op::{Message, OpCode, Query},
    rr::{Name, RData, Record, RecordType, rdata::CNAME},
};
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
