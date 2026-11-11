use keepass::{db::fields, Database};
fn main() {
    let mut db = Database::new();
    let mut r = db.root_mut();
    r.add_entry().edit(|e| { e.set_unprotected(fields::TITLE, "E1"); e.set_protected(fields::PASSWORD, "pw"); });
    let mut g = r.add_group(); g.name = "G1".into(); g.add_entry().edit(|e| e.set_unprotected(fields::TITLE, "E2"));
    let xml = keepass::spike_to_xml(&db).unwrap();
    
    let cases: Vec<(&str, String)> = vec![
        ("unknown element at KeePassFile top", xml.replacen("<Meta>", "<Foo>x</Foo><Meta>", 1)),
        ("unknown element in Meta", xml.replacen("<Generator>", "<FutureMetaThing>1</FutureMetaThing><Generator>", 1)),
        ("unknown element in Root (before Group)", xml.replacen("<Root>", "<Root><FutureRootThing/>", 1)),
        ("unknown element in Group, before child groups/entries", xml.replacen("<Name>G1</Name>", "<Name>G1</Name><FutureGroupThing>1</FutureGroupThing>", 1)),
        ("unknown element in Group, after child entries", xml.replacen("</Entry></Group>", "</Entry><FutureGroupThing>1</FutureGroupThing></Group>", 1)),
        ("unknown element in Entry (start)", xml.replacen("<Entry><UUID>", "<Entry><FutureEntryThing>1</FutureEntryThing><UUID>", 1)),
        ("unknown element in Entry (end)", xml.replacen("</Entry>", "<FutureEntryThing>1</FutureEntryThing></Entry>", 1)),
        ("unknown element in Times", xml.replacen("<CreationTime>", "<FutureTime>2</FutureTime><CreationTime>", 1)),
        ("unknown attribute on Value", xml.replacen("<Value>", "<Value Foo=\"bar\">", 1)),
        ("unknown element in String", xml.replacen("<Key>Title</Key>", "<Key>Title</Key><Extra>1</Extra>", 1)),
    ];
    for (name, x) in cases {
        match keepass::spike_parse_xml(x.as_bytes()) {
            Ok(d) => {
                let back = keepass::spike_to_xml(&d).unwrap();
                println!("[{name}] parse OK; entries={} ; unknown text survives on re-serialise: {}", d.num_entries(), back.contains("Future") || back.contains("<Extra>") || back.contains("<Foo>"));
            }
            Err(e) => println!("[{name}] PARSE ERROR: {e}"),
        }
    }
}
