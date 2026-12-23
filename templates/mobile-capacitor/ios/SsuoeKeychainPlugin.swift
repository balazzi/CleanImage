import Foundation
import Security
import Capacitor
import SsuoeFfiSdk

/// SSUOE v4.0 — Domain-Agnostic iOS Keychain + Native ML-DSA-87 Capacitor Plugin.
/// Stores the 32-byte node seed in hardware-backed iOS Keychain (device-only, non-migrating)
/// and delegates FIPS 204 signing directly to `SsuoeFfiSdk.xcframework`.
@objc(SsuoeNativeSignerPlugin)
public class SsuoeKeychainPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "SsuoeNativeSignerPlugin"
    public let jsName = "SsuoeNativeSigner"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "provisionNodeSeed", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "signHostAttestation", returnType: CAPPluginReturnPromise)
    ]

    private let keychainService = "com.ssuoe.v4.universal.nodeseed"
    private let seedAccount = "mldsa87_node_seed_hex"
    private let nodeIdAccount = "ssuoe_node_id"

    private func writeKeychainItem(account: String, value: String) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)

        let attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        return SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess
    }

    private func readKeychainItem(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var out: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    private func consumeRustString(_ ptr: UnsafeMutablePointer<CChar>?) -> Result<String, NSError> {
        guard let ptr = ptr else {
            return .failure(NSError(domain: "SsuoeFfiSdk", code: -1, userInfo: [NSLocalizedDescriptionKey: "NULL_RUST_FFI_RESULT"]))
        }
        defer { ssuoe_free_string(ptr) }
        let value = String(cString: ptr)
        if value.hasPrefix("ERR:") {
            return .failure(NSError(domain: "SsuoeFfiSdk", code: -2, userInfo: [NSLocalizedDescriptionKey: value]))
        }
        return .success(value)
    }

    @objc func provisionNodeSeed(_ call: CAPPluginCall) {
        guard ssuoe_verify_abi_alignment() == 0 else {
            call.reject("SSUOE_C_ABI_ALIGNMENT_CHECK_FAILED")
            return
        }
        guard let seedHex = call.getString("seedHex")?.trimmingCharacters(in: .whitespacesAndNewlines),
              let nodeId = call.getString("nodeId")?.trimmingCharacters(in: .whitespacesAndNewlines),
              seedHex.count == 64 else {
            call.reject("INVALID_SEED_HEX_OR_NODE_ID")
            return
        }

        let pkResult = seedHex.withCString { cSeed in
            consumeRustString(ssuoe_derive_pubkey_sha256(cSeed))
        }

        switch pkResult {
        case .failure(let err):
            call.reject("MLDSA87_DERIVE_PUBKEY_FAILED: \(err.localizedDescription)")
        case .success(let pubkeySha256):
            guard writeKeychainItem(account: seedAccount, value: seedHex),
                  writeKeychainItem(account: nodeIdAccount, value: nodeId) else {
                call.reject("IOS_KEYCHAIN_WRITE_FAILED")
                return
            }
            call.resolve(["pubkeySha256": pubkeySha256])
        }
    }

    @objc func signHostAttestation(_ call: CAPPluginCall) {
        guard ssuoe_verify_abi_alignment() == 0 else {
            call.reject("SSUOE_C_ABI_ALIGNMENT_CHECK_FAILED")
            return
        }
        guard let inputObj = call.getObject("input"),
              let seedHex = readKeychainItem(account: seedAccount) else {
            call.reject("MISSING_INPUT_OR_UNPROVISIONED_NODE_SEED")
            return
        }
        let nodeId = readKeychainItem(account: nodeIdAccount) ?? "ios-edge-node"

        guard let inputData = try? JSONSerialization.data(withJSONObject: inputObj),
              let inputJson = String(data: inputData, encoding: .utf8) else {
            call.reject("INVALID_INPUT_JSON")
            return
        }

        let signResult = seedHex.withCString { cSeed in
            nodeId.withCString { cNode in
                inputJson.withCString { cInput in
                    consumeRustString(ssuoe_seal_universal_attestation(cSeed, cNode, cInput))
                }
            }
        }

        switch signResult {
        case .failure(let err):
            call.reject("MLDSA87_IOS_SIGN_FAILED: \(err.localizedDescription)")
        case .success(let envelopeJson):
            guard let envData = envelopeJson.data(using: .utf8),
                  let parsed = try? JSONSerialization.jsonObject(with: envData) as? [String: Any] else {
                call.reject("INVALID_ENVELOPE_JSON_FROM_RUST")
                return
            }
            call.resolve(parsed)
        }
    }
}
