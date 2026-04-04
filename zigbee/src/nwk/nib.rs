//! NWK information base
//!
//! See Section 3.5.
use core::mem;
use core::ops::Deref;
use core::ops::DerefMut;

use byte::BytesExt;
use byte::TryRead;
use byte::TryWrite;
use embedded_storage::ReadStorage;
use embedded_storage::Storage;
use heapless::Vec;
use heapless::index_map::FnvIndexMap;
use spin::Mutex;
use zigbee_macros::construct_ib;
use zigbee_macros::impl_byte;
use zigbee_types::ByteArray;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;
use zigbee_types::StorageVec;
use zigbee_types::storage::InMemoryStorage;

use crate::security::frame::SecurityLevel;

impl_byte! {
    #[tag(u8)]
    /// Zigbee device type.
    #[derive(Debug)]
    pub enum DeviceType {
        /// Zigbee coordinator
        Coordinator = 0x00,
        /// Zigbee router
        Router = 0x01,
        /// Zigbee end device
        EndDevice = 0x02,
        #[fallback = true]
        Invalid(u8),
    }
}

pub const NWK_COORDINATOR_ADDRESS: u16 = 0x0000;

/// See Section 3.5.1.
const NWKC_COORDINATOR_CAPABLE: bool = true;
const NWKC_DEFAULT_SECURITY_LEVEL: u8 = 0x00; // defined in stack profile
const NWKC_MIN_HEADER_OVERHEAD: u8 = 0x08;
const NWKC_PROTOCOL_VERSION: u8 = 0x02;
const NWKC_WAIT_BEFORE_VALIDATION: u32 = 0x9c40;
const NWKC_ROUTE_DISCOVERY_TIME: u32 = 0x4c4b4;
const NWKC_MAX_BROADCAST_JITTER: u32 = 0x7d0;
const NWKC_INITIAL_RREQ_RETRIES: u8 = 0x03;
const NWKC_RREQ_RETRIES: u8 = 0x02;
const NWKC_RREQ_RETRY_INTERVAL: u32 = 0x1f02;
const NWKC_MIN_RREQ_JITTER: u32 = 0x3f;
const NWKC_MAX_RREQ_JITTER: u32 = 0xfa0;
const NWKC_MAC_FRAME_OVERHEAD: u8 = 0x0b;

// implementation specific

// 1 for end device
const MAX_NEIGBOUR_TABLE: usize = 16;
// 0 for end devices
const MAX_ROUTE_TABLE: usize = 8;
const MAX_BROADCAST_TRANSACTION_TABLE: usize = 4;
const MAX_GROUP_ID_TABLE: usize = 4;
// 0 for end devices
const MAX_ROUTE_RECORD_TABLE: usize = 8;
const MAX_NWK_ADDRESS_MAP: usize = 16;
const MAX_MAC_INTERFACE_TABLE: usize = 1;
const MAX_SECURITY_KEYS: usize = 1;

construct_ib! {
    /// Network Information Base.
    ///
    /// See Section 3.5.2.
    pub struct Nib {
        /// Sequence number
        sequence_number: u8, // random value, read only
        passive_ack_timeout: u32, // stack profile
        max_broadcast_retries: u8 = 0x03,
        max_children: u8, // stack profile
        max_depth: u8, // stack profile, read only
        max_routers: u8, // stack profile
        neighbor_table: StorageVec<NwkNeighbor, MAX_NEIGBOUR_TABLE>,
        network_broadcast_delivery_time: u32, // stack profile
        report_constant_cost: u8 = 0x00, // 0x00 - 0x01
        route_table: StorageVec<NwkRoute, MAX_ROUTE_TABLE>,
        #[ctx = ()]
        #[ctx_write = ()]
        sym_link: bool = false, // bool
        capability_information: CapabilityInformation = CapabilityInformation::default(), // read only
        addr_alloc: u8 = 0x0, // 0x00 - 0x02
        #[ctx = ()]
        #[ctx_write = ()]
        use_tree_routing: bool = true,
        manager_addr: u16 = 0x0000, // <= 0xfff7
        max_source_route: u8 = 0x0c,
        update_id: u8 = 0x00,
        transaction_persistence_time: u16 = 0x01f4,
        network_address: u16 = 0xffff, //  <= 0xfff7
        stack_profile: u8, // <= 0x0f
        broadcast_transaction_table: StorageVec<TransactionRecord, MAX_BROADCAST_TRANSACTION_TABLE>,
        group_idtable: StorageVec<u16, MAX_GROUP_ID_TABLE>,
        extended_panid: u64 = 0x0000_0000_0000_0000, // <= 0xffff_ffff_ffff_fffe
        #[ctx = ()]
        #[ctx_write = ()]
        use_multicast: bool = true,
        route_record_table: StorageVec<RouteRecord, MAX_ROUTE_RECORD_TABLE>,
        #[ctx = ()]
        #[ctx_write = ()]
        is_concentrator: bool = false,
        concentrator_radius: u8 = 0x00,
        concentrator_discovery_time: u8 = 0x00,
        // nib security attributes
        security_level: SecurityLevel = SecurityLevel::EncMic32,
        security_material_set: StorageVec<NetworkSecurityMaterialDescriptor, MAX_SECURITY_KEYS>,
        active_key_seq_number: u8 = 0x00,
        #[ctx = ()]
        #[ctx_write = ()]
        all_fresh: bool = true,

        link_status_period: u8 = 0x0f,
        router_age_limit: u8 = 0x03,
        #[ctx = ()]
        #[ctx_write = ()]
        unique_addr: bool = true,
        address_map: StorageVec<AddressMap, MAX_NWK_ADDRESS_MAP>,
        #[ctx = ()]
        #[ctx_write = ()]
        time_stamp: bool = false,
        panid: u16 = 0xffff,
        tx_total: u16 = 0x0000,
        #[ctx = ()]
        #[ctx_write = ()]
        leave_request_allowed: bool = true,
        parent_information: u8 = 0x00,
        end_device_timeout_default: u8 = 0x08,
        #[ctx = ()]
        #[ctx_write = ()]
        leave_request_without_rejoin_allowed: bool = true,
        ieee_address: IeeeAddress, // read only
        // mac_interface_table: StorageVec<MacInterface, MAX_MAC_INTERFACE_TABLE>,
    }
}

impl_byte! {
//     /// Capability Information field for Rejoin Request
//     /// See Zigbee spec, Section 3.4.3.5.1.
    struct CapabilityInformationInner(u8);
}

impl CapabilityInformationInner {
    /// Device type: 1 = router, 0 = end device
    pub fn device_type(&self) -> u8 {
        (self.0 & mask::DEVICE_TYPE) >> offset::DEVICE_TYPE
    }

    #[must_use]
    pub fn set_device_type(mut self, value: u8) -> Self {
        self.0 = (self.0 & !mask::DEVICE_TYPE) | (value << offset::DEVICE_TYPE);
        self
    }

    /// Power source: 1 = mains, 0 = other
    pub fn power_source(&self) -> u8 {
        (self.0 & mask::POWER_SOURCE) >> offset::POWER_SOURCE
    }

    #[must_use]
    pub fn set_power_source(mut self, value: u8) -> Self {
        self.0 = (self.0 & !mask::POWER_SOURCE) | (value << offset::POWER_SOURCE);
        self
    }

    /// Receiver on when idle: 1 = enabled, 0 = may be disabled
    pub fn receiver_on_when_idle(&self) -> u8 {
        (self.0 & mask::RECEIVER_ON_WHEN_IDLE) >> offset::RECEIVER_ON_WHEN_IDLE
    }

    #[must_use]
    pub fn set_receiver_on_when_idle(mut self, value: u8) -> Self {
        self.0 = (self.0 & !mask::RECEIVER_ON_WHEN_IDLE) | (value << offset::RECEIVER_ON_WHEN_IDLE);
        self
    }

    /// Allocate address: 1 = must be issued a 16-bit address, 0 = self-selected
    pub fn allocate_address(&self) -> u8 {
        (self.0 & mask::ALLOCATE_ADDRESS) >> offset::ALLOCATE_ADDRESS
    }

    #[must_use]
    pub fn set_allocate_address(mut self, value: u8) -> Self {
        self.0 = (self.0 & !mask::ALLOCATE_ADDRESS) | (value << offset::ALLOCATE_ADDRESS);
        self
    }
}

mod offset {
    pub const DEVICE_TYPE: u8 = 1;
    pub const POWER_SOURCE: u8 = 2;
    pub const RECEIVER_ON_WHEN_IDLE: u8 = 3;
    pub const ALLOCATE_ADDRESS: u8 = 7;
}

mod mask {
    pub const DEVICE_TYPE: u8 = 0b0000_0010;
    pub const POWER_SOURCE: u8 = 0b0000_0100;
    pub const RECEIVER_ON_WHEN_IDLE: u8 = 0b0000_1000;
    pub const ALLOCATE_ADDRESS: u8 = 0b1000_0000;
}

#[derive(Clone, Debug, PartialEq)]
pub struct CapabilityInformation {
    alternate_pan_coordinator: bool, // always 0
    pub device_type: capability::DeviceType,
    pub power_source: capability::PowerSource,
    pub receiver_on_when_idle: bool,
    security_capability: bool, // SHALL have a value of 0
    allocate_address: bool,    // always 1
}

impl<C: Default> TryRead<'_, C> for CapabilityInformation {
    fn try_read(bytes: &[u8], ctx: C) -> byte::Result<(Self, usize)> {
        let (cap, offset) = CapabilityInformationInner::try_read(bytes, ctx)?;

        match CapabilityInformation::try_from(cap) {
            Ok(cap) => Ok((cap, offset)),
            Err(_) => Err(byte::Error::BadInput { err: "" }),
        }
    }
}

impl<C: Default> TryWrite<C> for CapabilityInformation {
    fn try_write(self, bytes: &mut [u8], ctx: C) -> byte::Result<usize> {
        CapabilityInformationInner::from(self).try_write(bytes, ctx)
    }
}

impl Default for CapabilityInformation {
    fn default() -> Self {
        Self {
            alternate_pan_coordinator: false,
            device_type: capability::DeviceType::default(),
            power_source: capability::PowerSource::default(),
            receiver_on_when_idle: false,
            security_capability: false,
            allocate_address: true,
        }
    }
}

impl TryFrom<CapabilityInformationInner> for CapabilityInformation {
    type Error = ();

    fn try_from(value: CapabilityInformationInner) -> Result<Self, Self::Error> {
        Ok(Self {
            device_type: capability::DeviceType::try_from(value.device_type())?,
            power_source: capability::PowerSource::try_from(value.power_source())?,
            receiver_on_when_idle: value.receiver_on_when_idle() > 0,
            allocate_address: value.allocate_address() > 0,
            ..Default::default()
        })
    }
}

impl From<CapabilityInformation> for CapabilityInformationInner {
    fn from(value: CapabilityInformation) -> Self {
        let inner = CapabilityInformationInner(0);
        inner
            .set_device_type(value.device_type as u8)
            .set_power_source(value.power_source as u8)
            .set_receiver_on_when_idle(value.receiver_on_when_idle.into())
            .set_allocate_address(value.allocate_address.into())
    }
}

impl CapabilityInformation {
    pub fn end_device() -> Self {
        Self::default()
    }

    pub fn alternate_pan_coordinator(&self) -> bool {
        self.alternate_pan_coordinator
    }

    pub fn security_capability(&self) -> bool {
        self.security_capability
    }

    pub fn allocate_address(&self) -> bool {
        self.allocate_address
    }
}

pub mod capability {
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub enum DeviceType {
        #[default]
        EndDevice = 0,
        Router = 1,
    }

    impl TryFrom<u8> for DeviceType {
        type Error = ();

        fn try_from(value: u8) -> Result<Self, Self::Error> {
            match value {
                0 => Ok(Self::EndDevice),
                1 => Ok(Self::Router),
                _ => Err(()),
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    pub enum PowerSource {
        MainPowered = 1,
        #[default]
        OtherPower = 0,
    }

    impl TryFrom<u8> for PowerSource {
        type Error = ();

        fn try_from(value: u8) -> Result<Self, Self::Error> {
            match value {
                1 => Ok(Self::MainPowered),
                0 => Ok(Self::OtherPower),
                _ => Err(()),
            }
        }
    }
}

impl_byte! {
    #[derive(Debug)]
    pub struct NwkNeighbor {
        //pub extended_address: IeeeAddress,
        pub network_address: ShortAddress,
        pub device_type: DeviceType,
        #[ctx = ()]
        pub rx_on_when_idle: bool,
        pub end_device_configuration: u16,
        // unused
        //timeout_counter: u32,
        //device_timeout: u32,
        pub relationship: Relationship,
        pub transmit_failure: u8,
        pub lqi: u8,
        pub outgoing_cost: u8,
        pub age: u8,
        // optional
        //incoming_beacon_timestamp: u8,
        //beacon_transmission_time: u8,
        #[ctx = ()]
        pub keepalive_received: bool,
        // we only support 1 mac interface currently
        //mac_interface_index: u8,
        // optional
        //mac_unicast_bytes_transmitted: u32,
        //mac_unicast_bytes_received: u32,
    }
}

impl_byte! {
    #[tag(u8)]
    /// The relationship between the neighbor and the current device
    /// R23: Table 3-71. Neighbor Table Entry Format (nwkNeighborTable)
    #[derive(Debug)]
    pub enum Relationship {
        Parent = 0x00,
        Child = 0x01,
        Sibling = 0x02,
        NoneOfAbove = 0x03,
        PreviousChild = 0x04,
        UnauthenticatedChild = 0x05,
        UnauthorizedChildWithRelayAllowed = 0x06,
        LostChild = 0x07,
        ChildWithAddressConflict = 0x08,
        BackboneMeshSibling = 0x09,
        #[fallback = true]
        Invalid(u8),
    }
}

/// See Table 3-67.
#[derive(Debug)]
#[repr(u8)]
pub(crate) enum RouteStatus {
    Active,
    DiscoveryUnderway,
    DiscoveryFailed,
    Inavtive,
    ValidationUnderway,
    Reserved,
}

impl_byte! {
    /// See Table 3-66.
    #[derive(Debug)]
    pub struct NwkRoute {
        pub destination_address: ShortAddress,
        pub next_hop_address: ShortAddress,
        status: u8,
    }
}

impl NwkRoute {
    pub(crate) fn status(&self) -> RouteStatus {
        let status = self.status & 0b111;
        if status > 0x4 {
            RouteStatus::Reserved
        } else {
            // SAFETY: any status <= 0x4 is a valid RouteStatus
            unsafe { mem::transmute::<u8, RouteStatus>(status) }
        }
    }

    /// A flag indicating that the destination indicated by this address does
    /// not store source routes.
    pub(crate) fn no_route_cache(&self) -> bool {
        (self.status >> 3) & 0b1 != 0
    }

    /// A flag indicating that the destination is a concentrator that issued a
    /// many-to-one route request.
    pub(crate) fn many_to_one(&self) -> bool {
        (self.status >> 4) & 0b1 != 0
    }

    /// A flag indicating that a route record command frame should be sent to
    /// the destination prior to the next data packet.
    pub(crate) fn route_record_required(&self) -> bool {
        (self.status >> 5) & 0b1 != 0
    }

    /// A flag indicating that the destination address is a Group ID.
    pub(crate) fn group_id(&self) -> bool {
        (self.status >> 6) & 0b1 != 0
    }
}

impl_byte! {
    /// See Table 3-70.
    #[derive(Debug)]
    pub struct TransactionRecord {
        pub source_address: ShortAddress,
        pub sequence_number: u8,
        pub expiration_time: u8,
    }
}

impl_byte! {
    /// See Table 3-59.
    #[derive(Debug)]
    pub struct RouteRecord {
        pub network_address: ShortAddress,
        pub relay_count: u16,
        pub path: StorageVec<ShortAddress, 16>,
    }
}

impl_byte! {
    pub struct AddressMap {
        pub ieee_address: IeeeAddress,
        pub network_address: ShortAddress,
    }
}

/// See Table 3-61.
#[derive(Debug)]
pub(crate) struct MacInterface {}

impl_byte! {
    /// See Table 4-3.
    #[derive(Debug)]
    pub struct NetworkSecurityMaterialDescriptor {
        pub key_seq_number: u8,
        pub outgoing_frame_counter: u32,
        pub incoming_frame_counter_set: StorageVec<IncomingFrameCounterDescriptor, MAX_NEIGBOUR_TABLE>,
        pub key: ByteArray<16>,
        pub network_key_type: u8,
    }
}

impl_byte! {
    /// See Table 4-4.
    #[derive(Debug)]
    pub struct IncomingFrameCounterDescriptor {
        pub sender_address: IeeeAddress,
        pub incoming_frame_counter: u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nib_set_vec() {
        let nib = Nib::new(NibStorage::default());
        nib.init();

        let mut set = StorageVec::<NetworkSecurityMaterialDescriptor, 1>::new();
        set.push(NetworkSecurityMaterialDescriptor {
            key_seq_number: 0,
            outgoing_frame_counter: 0,
            incoming_frame_counter_set: StorageVec(Vec::new()),
            key: ByteArray([0u8; 16]),
            network_key_type: 0,
        })
        .unwrap();
        nib.set_security_material_set(set);
        assert_eq!(nib.security_material_set().len(), 1);
    }

    #[test]
    fn nib_default() {
        init(NibStorage::default());
        let nib = get_ref();

        assert_eq!(nib.max_broadcast_retries(), 0x03);
        assert_eq!(nib.report_constant_cost(), 0x00);
        assert!(!nib.sym_link());
        assert_eq!(
            nib.capability_information(),
            CapabilityInformation::default()
        );
        assert_eq!(nib.addr_alloc(), 0x0);
        assert!(nib.use_tree_routing());
        assert_eq!(nib.manager_addr(), 0x0000);
        assert_eq!(nib.max_source_route(), 0x0c);
        assert_eq!(nib.update_id(), 0x00);
        assert_eq!(nib.transaction_persistence_time(), 0x01f4);
        assert_eq!(nib.network_address(), 0xffff);
        assert_eq!(nib.extended_panid(), 0x0000_0000_0000_0000);
        assert!(nib.use_multicast());
        assert!(!nib.is_concentrator());
        assert_eq!(nib.concentrator_radius(), 0x00);
        assert_eq!(nib.concentrator_discovery_time(), 0x00);
        assert_eq!(nib.link_status_period(), 0x0f);
        assert_eq!(nib.router_age_limit(), 0x03);
        assert!(nib.unique_addr());
        assert!(!nib.time_stamp());
        assert_eq!(nib.panid(), 0xffff);
        assert_eq!(nib.tx_total(), 0x0000);
        assert!(nib.leave_request_allowed());
        assert_eq!(nib.parent_information(), 0x00);
        assert_eq!(nib.end_device_timeout_default(), 0x08);
        assert!(nib.leave_request_without_rejoin_allowed());
    }

    #[test]
    fn storage_vec() {
        let mut vec = StorageVec::<u8, 3>::new();
        vec.push(1).unwrap();
        vec.push(2).unwrap();
        vec.push(3).unwrap();

        let mut buf = [0u8; 5];
        vec.try_write(&mut buf, byte::LE).unwrap();
        assert_eq!(buf, [0x03, 0x00, 0x01, 0x02, 0x03]);

        let (vec2, _) = StorageVec::<u8, 3>::try_read(&buf, byte::LE).unwrap();
        assert_eq!(vec2.len(), 3);
        assert_eq!(vec2[0], 1);
        assert_eq!(vec2[1], 2);
        assert_eq!(vec2[2], 3);
    }

    #[test]
    fn test_capability_information() {
        let cap = CapabilityInformation::default();
        assert_eq!(cap.device_type, capability::DeviceType::EndDevice);
        assert_eq!(cap.power_source, capability::PowerSource::OtherPower);
        assert_eq!(cap.receiver_on_when_idle, false);
        assert_eq!(cap.allocate_address(), true);
    }

    fn from_inner_to_capability_information() {
        let cap = CapabilityInformationInner(0)
            .set_device_type(1)
            .set_power_source(1)
            .set_receiver_on_when_idle(1);

        let cap = CapabilityInformation::try_from(cap).unwrap();

        assert_eq!(cap.device_type, capability::DeviceType::Router);
        assert_eq!(cap.power_source, capability::PowerSource::MainPowered);
        assert_eq!(cap.receiver_on_when_idle, true);
        assert_eq!(cap.allocate_address(), true);
    }

    fn from_capability_information_to_inner() {
        let cap = CapabilityInformation {
            device_type: capability::DeviceType::Router,
            power_source: capability::PowerSource::MainPowered,
            receiver_on_when_idle: true,
            ..Default::default()
        };

        let cap = CapabilityInformationInner::from(cap);

        assert_eq!(cap.device_type(), 1);
        assert_eq!(cap.power_source(), 1);
        assert_eq!(cap.receiver_on_when_idle(), 1);
        assert_eq!(cap.allocate_address(), 1);
    }
}
