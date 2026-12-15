// Swift smoke: register, configure, log.info (sys), emit (audit) with PII detail.
import Fasten

try Fasten.register("user", codes: [
    "USER_CREATED": Meta(
        id: "USER_CREATED", domain: "user", category: "account",
        action: "create", severity: .info,
        description: "New user account created", emitter: "auth-service"
    ),
])

try Fasten.configure(serviceID: "itest-swift", nodeID: "host-itest")

// 1. sys row
Fasten.log.info("startup_ok", fields: ["lang": "swift"])

// 2. audit row with PII detail
try Fasten.emit(
    "USER_CREATED",
    target: "u-42",
    actor: "admin",
    actorKind: .user,
    detail: [
        "email": "alice@acme.com",
        "api_key": "sk-secret-abc",
        "customer_token": "tok-substring-test", // substring match on "token"
        "nested": ["token": "xyz", "preserved": "ok"],
    ]
)
