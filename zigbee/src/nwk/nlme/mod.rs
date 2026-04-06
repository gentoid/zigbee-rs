//! Network Management Entity
//!
//! The NLME shall provide a management service to allow an application to
//! interact with the stack.
//!
//! it provides:
//! * configuring a new device
//! * starting a network
//! * joining, rejoining and leaving a network
//! * addressing
//! * neighbor discovery
//! * route discovery
//! * reception control
//! * routing
#![allow(dead_code)]

use embedded_storage::Storage;
use ieee802154::mac::AddressMode;
use ieee802154::mac::ExtendedAddress;
use ieee802154::mac::PanId;
use management::NlmeEdScanConfirm;
use management::NlmeEdScanRequest;
use management::NlmeJoinConfirm;
use management::NlmeJoinIndication;
use management::NlmeJoinRequest;
use management::NlmeJoinStatus;
use management::NlmeNetworkDiscoveryConfirm;
use management::NlmeNetworkFormationConfirm;
use management::NlmeNetworkFormationRequest;
use management::NlmePermitJoiningConfirm;
use management::NlmePermitJoiningRequest;
use management::NlmeStartRouterConfirm;
use management::NlmeStartRouterRequest;
use management::RejoinNetwork;
#[cfg(feature = "mock")]
use mockall::automock;
#[cfg(feature = "mock")]
use mockall::mock;
use thiserror::Error;
use zigbee_mac::Address;
use zigbee_mac::mlme::ChannelPage;
use zigbee_mac::mlme::LogicalChannel;
use zigbee_mac::mlme::MacError;
use zigbee_mac::mlme::Mlme;
use zigbee_mac::mlme::MlmeAssociateConfirm;
use zigbee_mac::mlme::MlmeAssociateRequest;
use zigbee_mac::mlme::MlmeAssociateStatus;
use zigbee_mac::mlme::ScanType;
use zigbee_types::ShortAddress;
use zigbee_types::StorageVec;
use zigbee_types::capability_information::CapabilityInformation;

use crate::nwk::nib;
use crate::nwk::nib::DeviceType;
use crate::nwk::nib::NWK_COORDINATOR_ADDRESS;
use crate::nwk::nib::Nib;
use crate::nwk::nib::NibStorage;
use crate::nwk::nib::NwkNeighbor;
use crate::nwk::nib::Relationship;
use crate::nwk::nlme::management::NetworkDescriptor;

/// Network management entity
pub mod management;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("mac error")]
    MacError(#[from] MacError),
}

/// Network management service - service access point
///
/// 3.2.2
///
/// allows the transport of management commands between the next higher layer
/// and the NLME.
#[cfg_attr(feature = "mock", automock)]
pub trait NlmeSap {
    /// 3.2.2.3
    async fn network_discovery<C: Iterator<Item = u8> + 'static>(
        &mut self,
        channels: C,
        duration: u8,
    ) -> Result<NlmeNetworkDiscoveryConfirm, NetworkError>;
    /// 3.2.2.5
    async fn network_formation(
        &self,
        request: NlmeNetworkFormationRequest,
    ) -> NlmeNetworkFormationConfirm;
    /// 3.2.2.7
    async fn permit_joining(&self, request: NlmePermitJoiningRequest) -> NlmePermitJoiningConfirm;
    /// 3.2.2.9
    async fn start_router(&self, request: NlmeStartRouterRequest) -> NlmeStartRouterConfirm;
    /// 3.2.2.11
    async fn ed_scan(&self, request: NlmeEdScanRequest) -> NlmeEdScanConfirm;
    // 3.2.2.13
    async fn join(&mut self, request: NlmeJoinRequest) -> NlmeJoinConfirm;

    async fn rejoin(&mut self) -> NlmeJoinConfirm;
}

pub struct Nlme<S, M> {
    pub nib: Nib<S>,
    mac: M,
}

impl<S, M> Nlme<S, M>
where
    S: Storage,
    M: Mlme,
{
    pub fn new(storage: S, mac: M) -> Self {
        let nib = Nib::new(storage);
        Self { nib, mac }
    }

    /// Handle MAC association procedure (initial join)
    /// Reference: R23, section 3.2.2.13.2.1
    async fn handle_mac_association(&mut self, request: NlmeJoinRequest) -> NlmeJoinConfirm {
        // Convert NLME join request to MLME associate request
        // Reference: Zigbee R23, section 3.2.2.13.2.1
        // IEEE 802.15.4-2020, section 6.2.11.1
        let mlme_request = MlmeAssociateRequest {
            logical_channel: LogicalChannel::_11, // TODO: Get actual logical channel from NIB
            channel_page: ChannelPage::_24GHz,
            coord_addr_mode: AddressMode::Extended,
            coord_pan_id: PanId(0x0000), // TODO: Get actual PAN ID from discovery
            coord_address: Address::Extended(PanId(0x00), ExtendedAddress(0x00)), /* TODO: Get actual coordinator address */
            capability_information: request.capability_information.clone(),
            security_enable: request.security_enabled,
        };

        // Send MLME-ASSOCIATE.request to MAC layer
        match self.mac.associate(mlme_request).await {
            Ok(confirm) => {
                // Process MLME-ASSOCIATE.confirm
                match confirm.status {
                    MlmeAssociateStatus::Success => {
                        // Association successful - update NIB and neighbor table
                        let network_address = confirm.assoc_short_address;

                        // Update NIB with network parameters
                        self.update_nib_after_join(
                            network_address,
                            request.extended_pan_id,
                            request.capability_information,
                        )
                        .await;

                        // Update neighbor table with parent information
                        self.update_neighbor_table_after_join().await;

                        NlmeJoinConfirm {
                            status: NlmeJoinStatus::Success,
                            network_address,
                            extended_pan_id: request.extended_pan_id,
                            enhanced_beacon_type: false,
                            mac_interface_index: 0u8,
                        }
                    }
                    MlmeAssociateStatus::PanAtCapacity => NlmeJoinConfirm {
                        status: NlmeJoinStatus::NetworkAtCapacity,
                        network_address: ShortAddress::CoordAddress,
                        extended_pan_id: 0u64,
                        enhanced_beacon_type: false,
                        mac_interface_index: 0u8,
                    },
                    MlmeAssociateStatus::PanAccessDenied => NlmeJoinConfirm {
                        status: NlmeJoinStatus::NotPermitted,
                        network_address: ShortAddress::CoordAddress,
                        extended_pan_id: 0u64,
                        enhanced_beacon_type: false,
                        mac_interface_index: 0u8,
                    },
                }
            }
            Err(MacError::AssociationFailed) => NlmeJoinConfirm {
                status: NlmeJoinStatus::NotPermitted,
                network_address: ShortAddress::CoordAddress,
                extended_pan_id: 0u64,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            },
            Err(MacError::InvalidParameter) => NlmeJoinConfirm {
                status: NlmeJoinStatus::InvalidRequest,
                network_address: ShortAddress::CoordAddress,
                extended_pan_id: 0u64,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            },
            Err(_) => NlmeJoinConfirm {
                status: NlmeJoinStatus::SecurityFailure,
                network_address: ShortAddress::CoordAddress,
                extended_pan_id: 0u64,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            },
        }
    }

    /// Handle NWK rejoin procedure
    /// Reference: R23, section 3.2.2.13.2.2
    async fn handle_nwk_rejoin(&self, request: NlmeJoinRequest) -> NlmeJoinConfirm {
        // TODO: Implement NWK rejoin procedure
        // This should involve:
        // 1. Sending rejoin request to known network
        // 2. Using stored network information
        // 3. Skipping full discovery process

        // For now, simulate successful rejoin
        let rejoin_successful = true; // Simulated success

        if rejoin_successful {
            // TODO: Restore network address from NIB
            let network_address = ShortAddress::from(0x5678); // Simulated restored address

            NlmeJoinConfirm {
                status: NlmeJoinStatus::Success,
                network_address,
                extended_pan_id: request.extended_pan_id,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            }
        } else {
            NlmeJoinConfirm {
                status: NlmeJoinStatus::SecurityFailure,
                network_address: ShortAddress::CoordAddress,
                extended_pan_id: 0u64,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            }
        }
    }

    /// Handle secure rejoin procedure
    /// Reference: R23, section 3.2.2.13.2.3
    async fn handle_secure_rejoin(&self, request: NlmeJoinRequest) -> NlmeJoinConfirm {
        // TODO: Implement secure rejoin procedure
        // This should involve:
        // 1. Security key exchange
        // 2. Secure authentication
        // 3. Encrypted communication setup

        // For now, simulate successful secure rejoin
        let secure_rejoin_successful = true; // Simulated success

        if secure_rejoin_successful {
            // TODO: Restore network address from NIB
            let network_address = ShortAddress::from(0x9ABC); // Simulated restored address

            NlmeJoinConfirm {
                status: NlmeJoinStatus::Success,
                network_address,
                extended_pan_id: request.extended_pan_id,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            }
        } else {
            NlmeJoinConfirm {
                status: NlmeJoinStatus::SecurityFailure,
                network_address: ShortAddress::CoordAddress,
                extended_pan_id: 0u64,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            }
        }
    }

    /// Update NIB after successful join
    /// Reference: R23, section 3.2.2.13.3
    async fn update_nib_after_join(
        &self,
        network_address: ShortAddress,
        extended_pan_id: u64,
        capability_information: CapabilityInformation,
    ) {
        // Update network address in NIB
        self.nib.set_network_address(network_address);

        // Update extended PAN ID
        self.nib.set_extended_panid(extended_pan_id);

        // Update device type based on capability information
        // Reference: R23, Table 3.52 - nwkCapabilityInformation
        self.nib.set_capability_information(capability_information);

        // Update sequence number
        self.nib.set_sequence_number(0);

        // Update other network parameters
        // TODO: Update logical channel, PAN ID, etc.
    }

    /// Update neighbor table after successful join
    /// Reference: R23, section 3.2.2.13.3
    async fn update_neighbor_table_after_join(&self) {
        // TODO: Get parent information from MAC layer
        // For now, create a placeholder parent entry
        let parent_neighbor = NwkNeighbor {
            network_address: ShortAddress::CoordAddress,
            device_type: DeviceType::Coordinator,
            rx_on_when_idle: true,
            end_device_configuration: 0,
            relationship: Relationship::Parent,
            transmit_failure: 0,
            lqi: 0,
            outgoing_cost: 0,
            age: 0,
            keepalive_received: false,
        };

        // Add parent to neighbor table
        let mut neighbor_table = self.nib.neighbor_table().0;
        neighbor_table.push(parent_neighbor).unwrap();
        self.nib.set_neighbor_table(StorageVec(neighbor_table));
    }

    /// Handle channel change procedure
    /// Reference: R23, section 3.2.2.13.2.4
    async fn handle_channel_change(&self, request: NlmeJoinRequest) -> NlmeJoinConfirm {
        // TODO: Implement channel change procedure
        // This should involve:
        // 1. Changing operational channel to that identified in ScanChannels
        // 2. Updating NIB with new channel information
        // 3. Notifying upper layers of channel change

        // For now, simulate successful channel change
        let channel_change_successful = true; // Simulated success

        if channel_change_successful {
            // TODO: Update NIB with new channel
            // TODO: Notify upper layers

            // Return current network address (device remains joined)
            let network_address = ShortAddress::from(0xABCD); // Simulated current address

            NlmeJoinConfirm {
                status: NlmeJoinStatus::Success,
                network_address,
                extended_pan_id: request.extended_pan_id,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            }
        } else {
            NlmeJoinConfirm {
                status: NlmeJoinStatus::ChannelMismatch,
                network_address: ShortAddress::CoordAddress,
                extended_pan_id: 0u64,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            }
        }
    }
}

impl<S, M> NlmeSap for Nlme<S, M>
where
    M: Mlme,
    S: Storage,
{
    // Zigbee Specification R23: 3.2.2.3 NLME-NETWORK-DISCOVERY.request
    async fn network_discovery<C: Iterator<Item = u8>>(
        &mut self,
        channels: C,
        duration: u8,
    ) -> Result<NlmeNetworkDiscoveryConfirm, NetworkError> {
        // Scan for networks on specified channels
        let scan_result = self
            .mac
            .scan_network(ScanType::Active, channels, duration)
            // TODO: Add proper error logging
            .await?;

        // Build neighbor table from scan results
        // Each discovered network becomes a potential neighbor
        let neighbor_table = scan_result
            .pan_descriptor
            .iter()
            .filter_map(|pd| match pd.coord_address {
                Address::Short(_, short_address) => Some(NwkNeighbor {
                    network_address: ShortAddress::from(&short_address),
                    device_type: if short_address.0 == NWK_COORDINATOR_ADDRESS {
                        DeviceType::Coordinator
                    } else {
                        DeviceType::Router
                    },
                    rx_on_when_idle: false,
                    end_device_configuration: 0,
                    relationship: Relationship::Parent, // beacon from parent
                    transmit_failure: 0,
                    lqi: pd.link_quality,
                    outgoing_cost: 0,
                    age: 0,
                    keepalive_received: false,
                }),
                // TODO: Implement extended address handling
                Address::Extended(_, _) => None,
            })
            .collect();

        self.nib.set_neighbor_table(StorageVec(neighbor_table));

        // Convert PAN descriptors to network descriptors
        // Reference: R23, section 3.2.2.3.3
        let network_descriptor = scan_result
            .pan_descriptor
            .into_iter()
            .map(From::from)
            .collect();

        // TODO: Add more detailed status information
        Ok(NlmeNetworkDiscoveryConfirm { network_descriptor })
    }

    async fn network_formation(
        &self,
        _request: NlmeNetworkFormationRequest,
    ) -> NlmeNetworkFormationConfirm {
        todo!()
    }

    // Permitting Devices to Join a Network
    // Figure 3-39
    async fn permit_joining(&self, _request: NlmePermitJoiningRequest) -> NlmePermitJoiningConfirm {
        NlmePermitJoiningConfirm {
            status: NlmeJoinStatus::InvalidRequest,
        }
    }

    async fn start_router(&self, _request: NlmeStartRouterRequest) -> NlmeStartRouterConfirm {
        todo!()
    }

    async fn ed_scan(&self, _request: NlmeEdScanRequest) -> NlmeEdScanConfirm {
        todo!()
    }

    // R23: 3.2.2.13 NLME-JOIN.request
    async fn join(&mut self, request: NlmeJoinRequest) -> NlmeJoinConfirm {
        // 3.2.2.13 NLME-JOIN.request
        // Reference: Zigbee Specification R23, section 3.2.2.13

        // Dispatch to appropriate handler based on operation type
        match request.rejoin_network {
            RejoinNetwork::InitialJoin => self.handle_mac_association(request).await,
            RejoinNetwork::Rejoin => self.handle_nwk_rejoin(request).await,
            RejoinNetwork::SecureRejoin => self.handle_secure_rejoin(request).await,
            RejoinNetwork::ChangeChannel => self.handle_channel_change(request).await,
            RejoinNetwork::Invalid(_) => NlmeJoinConfirm {
                status: NlmeJoinStatus::InvalidRequest,
                network_address: ShortAddress::CoordAddress,
                extended_pan_id: 0u64,
                enhanced_beacon_type: false,
                mac_interface_index: 0u8,
            },
        }
    }

    // 3.2.2.15 NLME-JOIN.request for rejoin operation
    async fn rejoin(&mut self) -> NlmeJoinConfirm {
        // TODO: Read extended_pan_id from NIB
        // This should come from the network information stored when the device
        // was previously joined to the network
        // Reference: R23, section 3.2.2.15.1
        let extended_pan_id = 0u64; // TODO: Read from NIB

        // Create rejoin request with appropriate parameters
        // Reference: R23, Table 3.50
        let request = NlmeJoinRequest {
            extended_pan_id,
            rejoin_network: RejoinNetwork::SecureRejoin, // Rejoin with security
            scan_channels: 0x00000000,                   /* No scanning for rejoin (use all
                                                          * channels) */
            scan_duration: 0x00, // No scanning for rejoin
            capability_information: CapabilityInformation::end_device(),
            security_enabled: true, // Security required for rejoin
        };

        // Delegate to the main join function
        // The join function should handle rejoin differently than initial join
        self.join(request).await
    }
}
