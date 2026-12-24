use quick_xml::events::Event;
use quick_xml::Reader;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub protocol: String,
    pub port: u16,
    pub service_name: String,
}

pub fn parse_services_xml(xml: &str) -> Result<Vec<ServiceEntry>, String> {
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
                            service_name = String::from_utf8_lossy(&attr.value).to_string();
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

fn extract_port_attrs(e: &quick_xml::events::BytesStart<'_>) -> (String, Option<u16>) {
    let mut protocol = String::new();
    let mut port: Option<u16> = None;

    for attr in e.attributes().with_checks(false).flatten() {
        let key = attr.key.as_ref();
        let val = String::from_utf8_lossy(&attr.value).to_string();
        if key == b"protocol" {
            protocol = val;
        } else if key == b"portid" {
            port = val.parse::<u16>().ok();
        }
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
}
