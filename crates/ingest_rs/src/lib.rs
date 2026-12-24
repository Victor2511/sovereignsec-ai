use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub protocol: String,
    pub port: u16,
    pub service_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryRecord {
    pub kind: String,
    pub locator: String,
    pub summary: String,
}

pub fn parse_services_xml(xml: &str) -> Result<Vec<ServiceEntry>, String> {
    if xml.trim().is_empty() {
        return Err("empty_xml_input".to_string());
    }

    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut services = Vec::new();
    let mut buf = Vec::new();
    let mut current_port: Option<(String, u16)> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.name().as_ref() == b"port" => {
                let (protocol, port) = extract_port_attrs(&e);
                if let Some(p) = port {
                    current_port = Some((protocol, p));
                }
            }
            Ok(Event::Empty(e)) if e.name().as_ref() == b"port" => {
                let (protocol, port) = extract_port_attrs(&e);
                if let Some(p) = port {
                    services.push(ServiceEntry {
                        protocol,
                        port: p,
                        service_name: String::from("unknown"),
                    });
                }
            }
            Ok(Event::Empty(e)) | Ok(Event::Start(e)) if e.name().as_ref() == b"service" => {
                if let Some((protocol, port)) = current_port.take() {
                    let mut service_name = String::from("unknown");
                    for attr in e.attributes().with_checks(false).flatten() {
                        if attr.key.as_ref() == b"name" {
                            let val = String::from_utf8_lossy(&attr.value).trim().to_string();
                            if !val.is_empty() {
                                service_name = val;
                            }
                        }
                    }
                    services.push(ServiceEntry {
                        protocol,
                        port,
                        service_name,
                    });
                }
            }
            Ok(Event::End(e)) if e.name().as_ref() == b"port" => {
                if let Some((protocol, port)) = current_port.take() {
                    services.push(ServiceEntry {
                        protocol,
                        port,
                        service_name: String::from("unknown"),
                    });
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(format!("XML parse error: {err}")),
            _ => {}
        }
        buf.clear();
    }

    Ok(services)
}

pub fn parse_json_findings(raw_json: &str, max_items: usize) -> Result<Vec<TelemetryRecord>, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err("empty_json_input".to_string());
    }
    if max_items == 0 {
        return Ok(Vec::new());
    }

    let val: Value = serde_json::from_str(trimmed).map_err(|e| format!("json_parse_error:{e}"))?;
    let mut out = Vec::new();

    match val {
        Value::Array(arr) => {
            for (idx, item) in arr.into_iter().take(max_items).enumerate() {
                let summary = item
                    .get("summary")
                    .or_else(|| item.get("name"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("json_entry")
                    .to_string();
                out.push(TelemetryRecord {
                    kind: "json_item".to_string(),
                    locator: format!("json[{idx}]"),
                    summary,
                });
            }
        }
        Value::Object(map) => {
            for (k, v) in map.into_iter().take(max_items) {
                let summary = match &v {
                    Value::Array(a) => format!("array(len={})", a.len()),
                    Value::Object(o) => format!("object(keys={})", o.len()),
                    other => other.to_string(),
                };
                out.push(TelemetryRecord {
                    kind: "json_field".to_string(),
                    locator: format!("$.{k}"),
                    summary,
                });
            }
        }
        _ => return Err("json_root_must_be_object_or_array".to_string()),
    }

    Ok(out)
}

pub fn parse_log_lines(raw_logs: &str, source: &str, max_lines: usize) -> Vec<TelemetryRecord> {
    let src = if source.trim().is_empty() {
        "log"
    } else {
        source.trim()
    };
    if max_lines == 0 {
        return Vec::new();
    }

    raw_logs
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let clean = line.trim();
            if clean.is_empty() {
                None
            } else {
                Some(TelemetryRecord {
                    kind: "log_line".to_string(),
                    locator: format!("{src}:L{}", idx + 1),
                    summary: clean.to_string(),
                })
            }
        })
        .take(max_lines)
        .collect()
}

fn extract_port_attrs(e: &quick_xml::events::BytesStart<'_>) -> (String, Option<u16>) {
    let mut protocol = String::new();
    let mut port: Option<u16> = None;

    for attr in e.attributes().with_checks(false).flatten() {
        let key = attr.key.as_ref();
        let val = String::from_utf8_lossy(&attr.value).trim().to_string();
        if key == b"protocol" {
            protocol = val;
        } else if key == b"portid" {
            port = val.parse::<u16>().ok();
        }
    }

    if protocol.is_empty() {
        protocol = String::from("tcp");
    }

    (protocol, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_nmap_ports() {
        let sample = r#"
            <nmaprun>
              <ports>
                <port protocol="tcp" portid="445"><service name="microsoft-ds"/></port>
                <port protocol="tcp" portid="3389"/>
              </ports>
            </nmaprun>
        "#;
        let parsed = parse_services_xml(sample).expect("valid xml");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].port, 445);
        assert_eq!(parsed[0].service_name, "microsoft-ds");
        assert_eq!(parsed[1].port, 3389);
        assert_eq!(parsed[1].service_name, "unknown");
    }

    #[test]
    fn rejects_empty_services_xml() {
        let err = parse_services_xml("   \n\t  ").expect_err("must reject empty xml");
        assert_eq!(err, "empty_xml_input");
    }

    #[test]
    fn defaults_missing_protocol_to_tcp() {
        let sample = r#"<ports><port portid="5985"/></ports>"#;
        let parsed = parse_services_xml(sample).expect("valid xml");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, "tcp");
        assert_eq!(parsed[0].port, 5985);
    }

    #[test]
    fn parses_json_array_and_object_with_bounds() {
        let arr_json = r#"[{"name":"DC01.corp.local"},{"summary":"Kerberoastable SPN"}]"#;
        let parsed_arr = parse_json_findings(arr_json, 1).expect("valid json array");
        assert_eq!(parsed_arr.len(), 1);
        assert_eq!(parsed_arr[0].locator, "json[0]");
        assert_eq!(parsed_arr[0].summary, "DC01.corp.local");

        let obj_json = r#"{"nodes":[1,2,3],"meta":{"version":4}}"#;
        let parsed_obj = parse_json_findings(obj_json, 10).expect("valid json object");
        assert_eq!(parsed_obj.len(), 2);
    }

    #[test]
    fn parses_log_lines_skipping_blanks() {
        let logs = "\n  EventID=4624 host=dc01  \r\n\r\n  EventID=4769 spn=MSSQLSvc  \n";
        let records = parse_log_lines(logs, "sysmon", 10);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].locator, "sysmon:L2");
        assert_eq!(records[1].locator, "sysmon:L4");
    }
}
