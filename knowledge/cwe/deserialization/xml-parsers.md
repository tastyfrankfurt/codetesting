# Deserialization: XML Parsers

Part of `index.md`. CWE-611 improper restriction of XML external entity references
(XXE) and 776 unrestricted recursive entity expansion ("billion laughs"). The parser
turns a document into file reads, outbound requests or memory exhaustion.

## Sinks

| Language | Parsers that resolve entities by default or by config | Hardened form |
|----------|------------------------------------------------------|---------------|
| Java | `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `XMLReader`, `Unmarshaller` from JAXB on a raw stream (defaults vary by JDK and library) | `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`, `XMLConstants.FEATURE_SECURE_PROCESSING`, `ACCESS_EXTERNAL_DTD` and `ACCESS_EXTERNAL_SCHEMA` set to `""`, `IS_SUPPORTING_EXTERNAL_ENTITIES` false |
| C# | `XmlDocument` with `XmlResolver` set (default before .NET 4.5.2), `XmlTextReader` with `DtdProcessing.Parse`, `XmlReaderSettings { DtdProcessing = Parse }` | `DtdProcessing.Prohibit`, `XmlResolver = null` |
| Python | `lxml.etree.XMLParser(resolve_entities=True)` (default before lxml 5), `xml.dom.pulldom` and `xml.sax` with external entities on, older `xml.etree` for 776 | `defusedxml`, `lxml` with `resolve_entities=False, no_network=True` |
| JS/TS | `libxmljs` `parseXml(data, { noent: true })`, `xml2js` is not affected, `xmldom` older versions | Leave `noent` off; avoid DTDs |
| Go | `encoding/xml` does not resolve external entities; cgo `libxml2` bindings can | Standard library parser |
| C/C++ | `libxml2` with `XML_PARSE_NOENT` or `XML_PARSE_DTDLOAD`, Xerces-C defaults, Expat older versions for 776 | `XML_PARSE_NONET`, no `NOENT`; Expat 2.4 or later has expansion limits |
| Rust | `quick-xml` and `roxmltree` do not resolve external entities; `libxml` bindings can | Pure Rust parsers |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Disallow DOCTYPE | Refuse any DTD. Strongest, stops both 611 and 776 |
| Disable external entities and DTD loading | Each factory needs its own features set |
| Safe library | `defusedxml`, platform parsers documented as safe by default for the version in use |

## Unsafe Shapes

1. **Default factory on request XML.** `DocumentBuilderFactory.newInstance().
   newDocumentBuilder().parse(request.getInputStream())`. Patterns: `direct`,
   `cross-function` (a shared `parseXml` helper).
2. **Hidden XML.** SOAP endpoints, SAML assertions, SVG and Office file uploads, RSS
   feeds and XSLT inputs are XML too.
3. **Partial hardening.** External general entities disabled but parameter entities or
   external DTD loading left on.
4. **Expansion.** Nested internal entities with no expansion limit (776).

## Safe Shapes

- goodG2B: the XML is a file shipped with the program.
- goodB2G: DOCTYPE is disallowed, or every external entity feature is off, on the
  factory instance that parses the untrusted document.

## False Positive Traps

- Hardening set on one factory does not protect another; check the instance used.
- Many parsers became safe by default in recent versions. Check the version in the
  lockfile before reporting; if unknown, say so and rate `medium`.
- XXE that reaches an outbound URL is also an SSRF fact; note it for external-calls.
