#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ErrorCode(u64);

impl ErrorCode {
    pub const NONE: Self = Self(0x00);
    pub const INTERNAL: Self = Self(0x01);
    pub const PROTOCOL: Self = Self(0x02);
    pub const ENCODING: Self = Self(0x03);
    pub const SIZE: Self = Self(0x04);
    pub const FLOW: Self = Self(0x05);
    pub const LIMIT: Self = Self(0x06);
    pub const STATE: Self = Self(0x07);
    pub const FINAL_SIZE: Self = Self(0x08);
    pub const CRYPTO: Self = Self(0x09);
    pub const IDLE_TIMEOUT: Self = Self(0x0b);
    pub const SHUTTING_DOWN: Self = Self(0x0c);
    pub const RESOURCE_LIMIT: Self = Self(0x0d);
    pub const UNSUPPORTED: Self = Self(0x0e);
    pub const INVALID_REQUEST: Self = Self(0x0f);
    pub const POLICY_BLOCKED: Self = Self(0x10);
    pub const AUTHORIZATION_DENIED: Self = Self(0x12);
    pub const DESTINATION_UNREACHABLE: Self = Self(0x13);
    pub const CONNECTION_REFUSED: Self = Self(0x14);
    pub const TIMEOUT: Self = Self(0x15);
    pub const DATAGRAM_TOO_LARGE: Self = Self(0x17);
    pub const IP_ADDRESS_NOT_AVAILABLE: Self = Self(0x40);
    pub const IP_GROUP_NOT_ALLOWED: Self = Self(0x41);
    pub const IP_MTU_EXCEEDED: Self = Self(0x42);
    pub const IP_MALFORMED_PACKET: Self = Self(0x43);
    pub const REASSEMBLY_FAILED: Self = Self(0x18);
    pub const RESOLUTION_FAILED: Self = Self(0x16);
    pub const AUTHENTICATION_FAILED: Self = Self(0x11);
    pub const VERSION_NEGOTIATION_FAILED: Self = Self(0x0a);

    pub const fn from_wire(value: u64) -> Self {
        Self(value)
    }

    pub const fn to_wire(self) -> u64 {
        self.0
    }
}

impl core::fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "0x{:02x}", self.0)
    }
}
