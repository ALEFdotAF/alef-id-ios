import Foundation

public enum ALEFIDJSONValue: Sendable, Equatable, Decodable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case object([String: ALEFIDJSONValue])
    case array([ALEFIDJSONValue])
    case null

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let value = try? container.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? container.decode(Double.self) {
            self = .number(value)
        } else if let value = try? container.decode(String.self) {
            self = .string(value)
        } else if let value = try? container.decode([String: ALEFIDJSONValue].self) {
            self = .object(value)
        } else if let value = try? container.decode([ALEFIDJSONValue].self) {
            self = .array(value)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value."
            )
        }
    }
}

public struct ALEFIDUserInfo: Sendable, Equatable, Decodable {
    public let subject: String
    public let name: String?
    public let preferredUsername: String?
    public let email: String?
    public let emailVerified: Bool?
    public let claims: [String: ALEFIDJSONValue]

    private enum CodingKeys: String, CodingKey {
        case subject = "sub"
        case name
        case preferredUsername = "preferred_username"
        case email
        case emailVerified = "email_verified"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        subject = try container.decode(String.self, forKey: .subject)
        name = try container.decodeIfPresent(String.self, forKey: .name)
        preferredUsername = try container.decodeIfPresent(String.self, forKey: .preferredUsername)
        email = try container.decodeIfPresent(String.self, forKey: .email)
        emailVerified = try container.decodeIfPresent(Bool.self, forKey: .emailVerified)

        let allClaims = try decoder.container(keyedBy: ALEFIDDynamicCodingKey.self)
        var decodedClaims: [String: ALEFIDJSONValue] = [:]
        for key in allClaims.allKeys {
            decodedClaims[key.stringValue] = try allClaims.decode(ALEFIDJSONValue.self, forKey: key)
        }
        claims = decodedClaims
    }
}

private struct ALEFIDDynamicCodingKey: CodingKey {
    let stringValue: String
    let intValue: Int?

    init?(stringValue: String) {
        self.stringValue = stringValue
        intValue = nil
    }

    init?(intValue: Int) {
        stringValue = String(intValue)
        self.intValue = intValue
    }
}
