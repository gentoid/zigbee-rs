use zigbee_macros::impl_byte;
use zigbee_types::capability_information::CapabilityInformation;

impl_byte! {
    /// Rejoin Request Command Frame
    #[derive(Debug, Clone)]
    pub struct RejoinRequest {
        pub capability_information: CapabilityInformation,
    }
}
