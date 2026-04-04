use zigbee_macros::impl_byte;

use crate::nwk::nib::CapabilityInformation;

impl_byte! {
    /// Rejoin Request Command Frame
    #[derive(Debug, Clone)]
    pub struct RejoinRequest {
        pub capability_information: CapabilityInformation,
    }
}
