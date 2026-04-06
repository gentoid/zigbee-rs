use config::Config;
use zigbee_types::ShortAddress;

pub mod config;
use crate::apl::descriptors::node_descriptor::LogicalType;
use crate::aps::apsme::Apsme;

/// provides an interface between the appication object, the device profile and
/// the APS
pub struct ZigbeeDevice<S, M> {
    config: Config,
    apsme: Apsme<S, M>,
}

/// zigbee network
pub struct ZigBeeNetwork {}

impl<S, M> ZigbeeDevice<S, M>
where
    S: embedded_storage::Storage,
    M: zigbee_mac::mlme::Mlme,
{
    /// creates a new instance
    pub fn new(config: Config, storage: S, mac: M) -> Self {
        Self {
            config,
            apsme: Apsme::new(storage, mac),
        }
    }

    /// configures the device
    pub fn configure(&self, _config: Config) {}

    /// Indicates if the device is connected to a zigbee network
    pub fn is_connected(&self) -> bool {
        false // TODO: check connection state
    }

    pub fn logical_type(&self) -> LogicalType {
        self.config.device_type
    }

    /// scans for nearby reachable networks by sending a beacon request
    pub async fn scan_for_available_networks(&mut self) {
        self.apsme.start_network_discovery().await;
        // TODO: send beacon requests to actively scan for networks
        // TODO: Beacon response (signal strenght - RSSI, network PAN ID, permit
        // to join)
    }

    /// tries to connect to the first reachable network by sending a join
    /// request
    pub async fn try_to_connect(
        &mut self,
        extended_pan_id: u64,
    ) -> Result<ShortAddress, crate::aps::apsme::basemgt::ApsmeBindRequestStatus> {
        match self.apsme.join_network(extended_pan_id).await {
            Ok(network_address) => {
                // TODO: send Association request to chosen network coordinator or router
                // TODO: coordinator/router responds with an association confirmation
                Ok(network_address)
            }
            Err(_status) => {
                // Convert NlmeJoinStatus to ApsmeBindRequestStatus
                // TODO: Proper error conversion
                Err(crate::aps::apsme::basemgt::ApsmeBindRequestStatus::IllegalRequest)
            }
        }
    }

    pub fn setup_security(&self) {
        // TODO: exchange security keys (pre-configured trust center link keys)
    }

    pub fn send_keep_alive(&self) {}

    pub fn send_data(&self, _input: &[u8]) {}

    /// 2.1.3.1 - Device Discovery
    /// is the process whereby a ZigBee device can discover other ZigBee
    /// devices.
    pub fn start_device_discovery(&self) {
        match self.config.device_discovery_type {
            config::DiscoveryType::IEEE => {
                todo!()
                // TODO: send IEEE address request as unicast to a particular
                // device TODO: wait for incoming frames
            }
            config::DiscoveryType::NWK => {
                todo!()
                // TODO: send NWK address request as broadcast with the known
                // IEEE address as data payload TODO: wait for
                // incoming frames
            }
        }
    }

    /// 2.1.3.2 - Service Discovery
    /// is the process whereby the capabilities of a given device are discovered
    /// by other devices.
    pub fn start_service_discovery(&self) {}
}

// Note: Default cannot be implemented for generic structs without default type
// parameters impl<S, M> Default for ZigbeeDevice<S, M>
// where
//     S: embedded_storage::Storage + Default,
//     M: zigbee_mac::mlme::Mlme + Default,
// {
//     fn default() -> Self {
//         Self::new(Config::default(), S::default(), M::default())
//     }
// }
