// crypwt-enclave: holds the CLI's sealing key in the Secure Enclave.
//
// The private key never leaves the chip. The CLI keeps only its handle (an opaque blob that
// works on this Mac alone) and the public key. Using the key needs Touch ID or the Mac
// password, so a process that reads the keychain or the config gets nothing it can use.
//
//   crypwt-enclave available
//   crypwt-enclave create                              -> {"handle": b64, "publicKey": b64}
//   crypwt-enclave derive <handle> <peer> --reason R   -> b64 ECDH shared secret
//
// Exit codes: 0 ok, 64 usage, 65 bad input, 69 no Secure Enclave, 70 failed, 75 cancelled.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum Code: Int32 {
  case usage = 64
  case badInput = 65
  case unavailable = 69
  case failed = 70
  case cancelled = 75
}

func fail(_ code: Code, _ message: String) -> Never {
  FileHandle.standardError.write(Data("crypwt-enclave: \(message)\n".utf8))
  exit(code.rawValue)
}

func accessControl() -> SecAccessControl {
  var error: Unmanaged<CFError>?
  guard
    let control = SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      [.privateKeyUsage, .userPresence],
      &error
    )
  else {
    fail(.failed, "could not create access control: \(String(describing: error?.takeRetainedValue()))")
  }
  return control
}

func decode(_ text: String, _ what: String) -> Data {
  guard let data = Data(base64Encoded: text) else { fail(.badInput, "\(what) is not base64") }
  return data
}

/// Asks for Touch ID (or the Mac password) once; the context then authorises the key operation.
func authenticate(reason: String) -> LAContext {
  let context = LAContext()
  context.localizedReason = reason
  let done = DispatchSemaphore(value: 0)
  var outcome: Error?
  var granted = false
  context.evaluateAccessControl(accessControl(), operation: .useKeyKeyExchange, localizedReason: reason) {
    ok, error in
    granted = ok
    outcome = error
    done.signal()
  }
  done.wait()
  if granted { return context }
  if let error = outcome as? LAError {
    switch error.code {
    case .userCancel, .appCancel, .systemCancel, .userFallback:
      fail(.cancelled, "cancelled")
    case .biometryNotAvailable, .passcodeNotSet:
      fail(.unavailable, error.localizedDescription)
    default:
      break
    }
  }
  fail(.failed, outcome?.localizedDescription ?? "authentication failed")
}

var args = Array(CommandLine.arguments.dropFirst())
guard let command = args.first else { fail(.usage, "usage: crypwt-enclave available|create|derive") }
args.removeFirst()

switch command {
case "available":
  exit(SecureEnclave.isAvailable ? 0 : Code.unavailable.rawValue)

case "create":
  guard SecureEnclave.isAvailable else { fail(.unavailable, "this Mac has no Secure Enclave") }
  do {
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl())
    let out: [String: String] = [
      "handle": key.dataRepresentation.base64EncodedString(),
      "publicKey": key.publicKey.x963Representation.base64EncodedString(),
    ]
    let json = try JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])
    FileHandle.standardOutput.write(json)
  } catch {
    fail(.failed, "could not create the key: \(error)")
  }

case "derive":
  var reason = "unlock your crypwt vault"
  if let at = args.firstIndex(of: "--reason") {
    guard at + 1 < args.count else { fail(.usage, "--reason needs a value") }
    reason = args[at + 1]
    args.removeSubrange(at...(at + 1))
  }
  guard args.count == 2 else { fail(.usage, "usage: crypwt-enclave derive <handle> <peer> --reason R") }
  guard SecureEnclave.isAvailable else { fail(.unavailable, "this Mac has no Secure Enclave") }
  let handle = decode(args[0], "handle")
  let peer: P256.KeyAgreement.PublicKey
  do {
    peer = try P256.KeyAgreement.PublicKey(x963Representation: decode(args[1], "peer key"))
  } catch {
    fail(.badInput, "peer key is not a P-256 public key")
  }
  let context = authenticate(reason: reason)
  do {
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
      dataRepresentation: handle, authenticationContext: context)
    let secret = try key.sharedSecretFromKeyAgreement(with: peer)
    let bytes = secret.withUnsafeBytes { Data($0) }
    FileHandle.standardOutput.write(Data(bytes.base64EncodedString().utf8))
  } catch {
    fail(.badInput, "the sealed key does not belong to this Mac or was damaged: \(error)")
  }

default:
  fail(.usage, "unknown command \(command)")
}
