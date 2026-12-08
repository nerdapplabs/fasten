import Foundation
import CFastenCore

// Calls into fasten-core's C ABI, and the JSON text the SDK hands it.

typealias CoreOut = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>

/// The text a fasten-core call writes to its out pointer, freed here.
func coreText(_ call: (CoreOut, CoreOut) -> FastenErrorCode) throws -> String {
    var out: UnsafeMutablePointer<CChar>?
    var err: UnsafeMutablePointer<CChar>?
    try coreCheck(call(&out, &err), err)
    defer { fasten_store_free_str(out) }
    return out.map { String(cString: $0) } ?? ""
}

/// Throws fasten-core's error for `rc`, with its message, and frees `err`.
func coreCheck(_ rc: FastenErrorCode, _ err: UnsafeMutablePointer<CChar>?) throws {
    let code = Int32(rc.rawValue)
    guard code != 0 else { return }
    let message = err.map { String(cString: $0) } ?? "fasten-core error \(code)"
    fasten_store_free_str(err)
    if code == FASTEN_ERR_ROW_REJECTED { throw RowRejectedError(message) }
    throw CoreError(code: code, message: message)
}

/// `value` as JSON text. Dictionary and array values are written as JSON
/// objects and arrays, keys as text. A non-finite number is written as
/// NaN, Infinity or -Infinity, which fasten-core's redaction turns into the
/// unredactable marker. A value with no JSON form, such as a Date, is
/// written as its description, a string.
func jsonText(_ value: Any) -> String {
    var out = ""
    writeJSON(value, into: &out)
    return out
}

private func writeJSON(_ value: Any, into out: inout String) {
    switch value {
    case let s as String:
        writeJSONString(s, into: &out)
    case let c as AnyCodable:
        writeJSON(c.value, into: &out)
    case let n as NSNumber where type(of: value) is NSNumber.Type:
        writeNSNumber(n, into: &out)
    case let b as Bool:
        out += b ? "true" : "false"
    case let i as Int: out += String(i)
    case let i as Int8: out += String(i)
    case let i as Int16: out += String(i)
    case let i as Int32: out += String(i)
    case let i as Int64: out += String(i)
    case let u as UInt: out += String(u)
    case let u as UInt8: out += String(u)
    case let u as UInt16: out += String(u)
    case let u as UInt32: out += String(u)
    case let u as UInt64: out += String(u)
    case let d as Double:
        writeDouble(d, text: "\(d)", into: &out)
    case let f as Float:
        writeDouble(Double(f), text: "\(f)", into: &out)
    case let c as CGFloat:
        writeDouble(Double(c), text: "\(Double(c))", into: &out)
    case let d as Decimal:
        out += NSDecimalNumber(decimal: d).stringValue
    case is NSNull:
        out += "null"
    case let d as [String: Any]:
        writeObject(d.map { ($0.key, $0.value) }, into: &out)
    case let d as [AnyHashable: Any]:
        writeObject(d.map { (String(describing: $0.key.base), $0.value) }, into: &out)
    case let a as [Any]:
        out += "["
        for (i, v) in a.enumerated() {
            if i > 0 { out += "," }
            writeJSON(v, into: &out)
        }
        out += "]"
    default:
        let m = Mirror(reflecting: value)
        if m.displayStyle == .optional {
            if let wrapped = m.children.first?.value { writeJSON(wrapped, into: &out) } else { out += "null" }
        } else {
            writeJSONString(String(describing: value), into: &out)
        }
    }
}

private func writeObject(_ members: [(String, Any)], into out: inout String) {
    out += "{"
    for (i, (k, v)) in members.enumerated() {
        if i > 0 { out += "," }
        writeJSONString(k, into: &out)
        out += ":"
        writeJSON(v, into: &out)
    }
    out += "}"
}

// Swift's description of a finite Double is its shortest round-trip form,
// which is a JSON number ("1e+16", "75.0", "-0.0").
private func writeDouble(_ d: Double, text: String, into out: inout String) {
    if d.isNaN { out += "NaN" } else if d.isInfinite { out += d < 0 ? "-Infinity" : "Infinity" } else { out += text }
}

// An NSNumber, as JSONSerialization and Objective-C code hand them over.
private func writeNSNumber(_ n: NSNumber, into out: inout String) {
    let type = String(cString: n.objCType)
    if type == "c" || type == "B" {
        out += n.boolValue ? "true" : "false"
    } else if ["f", "d"].contains(type) {
        writeDouble(n.doubleValue, text: "\(n.doubleValue)", into: &out)
    } else if type == "Q" || type == "L" || type == "I" || type == "S" || type == "C" {
        out += String(n.uint64Value)
    } else {
        out += String(n.int64Value)
    }
}

private func writeJSONString(_ s: String, into out: inout String) {
    out += "\""
    for u in s.unicodeScalars {
        switch u {
        case "\"": out += "\\\""
        case "\\": out += "\\\\"
        case "\n": out += "\\n"
        case "\r": out += "\\r"
        case "\t": out += "\\t"
        case _ where u.value < 0x20:
            out += String(format: "\\u%04x", u.value)
        default:
            out.unicodeScalars.append(u)
        }
    }
    out += "\""
}

/// The JSON text of member `key` of the object `json`, as written.
func memberText(_ key: String, in json: String) -> String? {
    let b = Array(json.utf8)
    let quote = UInt8(ascii: "\""), backslash = UInt8(ascii: "\\")
    let want = Array("\"\(key)\"".utf8)
    func isSpace(_ c: UInt8) -> Bool { c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D }
    func stringEnd(_ start: Int) -> Int {
        var k = start + 1
        while k < b.count {
            if b[k] == backslash { k += 2; continue }
            if b[k] == quote { return k + 1 }
            k += 1
        }
        return k
    }
    var i = 0, depth = 0
    var start: Int?
    while i < b.count, start == nil {
        switch b[i] {
        case quote:
            let end = stringEnd(i)
            if depth == 1, b[i..<end].elementsEqual(want) {
                var k = end
                while k < b.count, isSpace(b[k]) { k += 1 }
                if k < b.count, b[k] == UInt8(ascii: ":") {
                    k += 1
                    while k < b.count, isSpace(b[k]) { k += 1 }
                    start = k
                }
            }
            i = end
            continue
        case UInt8(ascii: "{"), UInt8(ascii: "["): depth += 1
        case UInt8(ascii: "}"), UInt8(ascii: "]"): depth -= 1
        default: break
        }
        i += 1
    }
    guard let start else { return nil }
    i = start
    depth = 0
    scan: while i < b.count {
        switch b[i] {
        case quote:
            i = stringEnd(i)
            continue
        case UInt8(ascii: "{"), UInt8(ascii: "["):
            depth += 1
        case UInt8(ascii: "}"), UInt8(ascii: "]"):
            if depth == 0 { break scan }
            depth -= 1
        case UInt8(ascii: ","):
            if depth == 0 { break scan }
        default:
            break
        }
        i += 1
    }
    var end = min(i, b.count)
    while end > start, isSpace(b[end - 1]) { end -= 1 }
    guard end > start else { return nil }
    return String(decoding: b[start..<end], as: UTF8.self)
}

/// The value of the JSON text `text`, as fasten-core writes it, or nil.
/// Objects are [String: Any], arrays [Any], null NSNull. An integer token
/// is an Int, or UInt64 past Int, and any other number a Double, the same
/// on every platform (JSONSerialization on Linux reads some floats as
/// decimals or rounds them).
func parseJSON(_ text: String) -> Any? {
    var p = JSONReader(Array(text.utf8))
    guard let v = p.value() else { return nil }
    p.skipSpace()
    return p.i == p.b.count ? v : nil
}

private struct JSONReader {
    let b: [UInt8]
    var i = 0
    init(_ b: [UInt8]) { self.b = b }

    mutating func skipSpace() {
        while i < b.count, b[i] == 0x20 || b[i] == 0x09 || b[i] == 0x0A || b[i] == 0x0D { i += 1 }
    }

    mutating func literal(_ s: String, _ v: Any) -> Any? {
        let u = Array(s.utf8)
        guard i + u.count <= b.count, Array(b[i..<i + u.count]) == u else { return nil }
        i += u.count
        return v
    }

    mutating func value() -> Any? {
        skipSpace()
        guard i < b.count else { return nil }
        switch b[i] {
        case UInt8(ascii: "{"):
            i += 1
            var obj: [String: Any] = [:]
            skipSpace()
            if i < b.count, b[i] == UInt8(ascii: "}") { i += 1; return obj }
            while true {
                skipSpace()
                guard let k = string() else { return nil }
                skipSpace()
                guard i < b.count, b[i] == UInt8(ascii: ":") else { return nil }
                i += 1
                guard let v = value() else { return nil }
                obj[k] = v
                skipSpace()
                guard i < b.count else { return nil }
                if b[i] == UInt8(ascii: ",") { i += 1; continue }
                if b[i] == UInt8(ascii: "}") { i += 1; return obj }
                return nil
            }
        case UInt8(ascii: "["):
            i += 1
            var arr: [Any] = []
            skipSpace()
            if i < b.count, b[i] == UInt8(ascii: "]") { i += 1; return arr }
            while true {
                guard let v = value() else { return nil }
                arr.append(v)
                skipSpace()
                guard i < b.count else { return nil }
                if b[i] == UInt8(ascii: ",") { i += 1; continue }
                if b[i] == UInt8(ascii: "]") { i += 1; return arr }
                return nil
            }
        case UInt8(ascii: "\""): return string()
        case UInt8(ascii: "t"): return literal("true", true)
        case UInt8(ascii: "f"): return literal("false", false)
        case UInt8(ascii: "n"): return literal("null", NSNull())
        default: return number()
        }
    }

    mutating func number() -> Any? {
        let start = i
        var integer = true
        while i < b.count {
            let c = b[i]
            if (0x30...0x39).contains(c) || c == UInt8(ascii: "-") || c == UInt8(ascii: "+") {
                i += 1
            } else if c == UInt8(ascii: ".") || c == UInt8(ascii: "e") || c == UInt8(ascii: "E") {
                integer = false
                i += 1
            } else {
                break
            }
        }
        let token = String(decoding: b[start..<i], as: UTF8.self)
        if integer {
            if let n = Int(token) { return n }
            if let u = UInt64(token) { return u }
        }
        return Double(token)
    }

    // The four hex digits of a \u escape, at i.
    mutating func hex4() -> UInt32? {
        guard i + 4 <= b.count,
              b[i..<i + 4].allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x46).contains($0 & 0xDF) })
        else { return nil }
        defer { i += 4 }
        return UInt32(String(decoding: b[i..<i + 4], as: UTF8.self), radix: 16)
    }

    mutating func string() -> String? {
        guard i < b.count, b[i] == UInt8(ascii: "\"") else { return nil }
        i += 1
        var out: [UInt8] = []
        while i < b.count {
            let c = b[i]
            if c == UInt8(ascii: "\"") {
                i += 1
                return String(decoding: out, as: UTF8.self)
            }
            if c != UInt8(ascii: "\\") {
                out.append(c)
                i += 1
                continue
            }
            guard i + 1 < b.count else { return nil }
            let e = b[i + 1]
            i += 2
            switch e {
            case UInt8(ascii: "n"): out.append(0x0A)
            case UInt8(ascii: "r"): out.append(0x0D)
            case UInt8(ascii: "t"): out.append(0x09)
            case UInt8(ascii: "b"): out.append(0x08)
            case UInt8(ascii: "f"): out.append(0x0C)
            case UInt8(ascii: "u"):
                guard var scalar = hex4() else { return nil }
                if (0xD800...0xDBFF).contains(scalar), i + 1 < b.count,
                   b[i] == UInt8(ascii: "\\"), b[i + 1] == UInt8(ascii: "u") {
                    let mark = i
                    i += 2
                    if let low = hex4(), (0xDC00...0xDFFF).contains(low) {
                        scalar = 0x10000 + ((scalar - 0xD800) << 10) + (low - 0xDC00)
                    } else {
                        i = mark
                    }
                }
                // A lone surrogate has no text form; U+FFFD stands in.
                let u = Unicode.Scalar(scalar) ?? "\u{FFFD}"
                out.append(contentsOf: Array(String(u).utf8))
            default: out.append(e)
            }
        }
        return nil
    }
}
