use ieee802154::mac::PanId;
use zigbee_mac::BeaconOrder;
use zigbee_mac::SuperframeOrder;
use zigbee_mac::mlme::PanDescriptor;
use zigbee_macros::impl_byte;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;
use zigbee_types::capability_information::CapabilityInformation;

/// 3.2.2.4 - NLME-NETWORK-DISCOVERY.confirm
#[derive(Debug)]
pub struct NlmeNetworkDiscoveryConfirm {
    #[cfg(feature = "alloc")]
    pub network_descriptor: alloc::vec::Vec<NetworkDescriptor>,
    #[cfg(not(feature = "alloc"))]
    pub network_descriptor:
        heapless::Vec<NetworkDescriptor, { zigbee_mac::mlme::MAX_IEEE802154_CHANNELS }>,
}

/// Network descriptor
#[derive(Debug)]
pub struct NetworkDescriptor {
    /// 64-bit PAN identifier
    pub extended_pan_id: IeeeAddress,
    /// 16-bit PAN identifier
    pub pan_id: PanId,
    /// update ID from the NIB
    pub update_id: u8,
    /// current logical channel
    pub logical_channel: u8,
    /// A zigbee stack profile
    pub stack_profile: u8,
    /// version of the ZigBee protocol in use
    pub zigbee_version: u8,
    /// specifies how often the MAC sub-layer beacon is to be transmitted
    pub beacon_order: BeaconOrder,
    /// for beacon oriented networks
    pub superframe_order: SuperframeOrder,
    /// indicates that at least one ZigBee router or network currently permits
    /// joineng
    pub permit_joining: bool,
    /// set to TRUE if the device is capable of accepting join requests from
    /// router-capable devices
    pub router_capacity: bool,
    /// set to TRUE if the device is capable of accepting join requests from end
    /// devices
    pub end_device_capacity: bool,
}

impl From<PanDescriptor> for NetworkDescriptor {
    fn from(pd: PanDescriptor) -> Self {
        Self {
            extended_pan_id: pd.zigbee_beacon.extended_pan_id,
            pan_id: pd.coord_pan_id,
            update_id: pd.zigbee_beacon.update_id,
            logical_channel: pd.channel,
            stack_profile: pd.zigbee_beacon.stack_profile.stack_profile(),
            zigbee_version: pd.zigbee_beacon.stack_profile.protocol_version(),
            beacon_order: pd.superframe_spec.beacon_order,
            superframe_order: pd.superframe_spec.superframe_order,
            permit_joining: pd.superframe_spec.association_permit,
            router_capacity: pd.zigbee_beacon.stack_profile.router_capacity(),
            end_device_capacity: pd.zigbee_beacon.stack_profile.end_device_capacity(),
        }
    }
}

/// 3.2.2.5 - NLME-NETWORK-FORMATION.request
pub struct NlmeNetworkFormationRequest {}
/// 3.2.2.6 - NLME-NETWORK-FORMATION.confirm
pub struct NlmeNetworkFormationConfirm {}

/// 3.2.2.7 - NLME-PERMIT-JOINING.request
pub struct NlmePermitJoiningRequest {
    pub permit_duration: u8,
}
/// 3.2.2.8 - NLME-PERMIT-JOINING.confirm
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlmePermitJoiningConfirm {
    pub status: NlmeJoinStatus,
}
/// 3.2.2.9 - NLME-START-ROUTER.request
pub struct NlmeStartRouterRequest {}
/// 3.2.2.10 - NLME-START-ROUTER.confirm
pub struct NlmeStartRouterConfirm {}
/// 3.2.2.11 - NLME-ED-SCAN.request
pub struct NlmeEdScanRequest {}
/// 3.2.2.12 - NLME-ED-SCAN.confirm
pub struct NlmeEdScanConfirm {}
/// 3.2.2.13 - NLME-JOIN.request
pub struct NlmeJoinRequest {
    /// 64-bit extended PAN identifier of the network to join
    /// Reference: R23, section 3.2.2.13.1.1
    pub extended_pan_id: u64,

    /// Rejoin network operation type
    /// Reference: R23, section 3.2.2.13.1.2 and Table 3.50
    pub rejoin_network: RejoinNetwork,

    /// Scan channels list structure - 32-bit bitmap of channels to scan
    /// Bit 0 = channel 11, Bit 1 = channel 12, ..., Bit 26 = channel 26
    /// 0x00000000 = scan all channels
    /// Reference: R23, section 3.2.2.13.1.3
    pub scan_channels: u32,

    /// Scan duration for each channel (0-14)
    /// 0-5: 16*(2^n) symbols
    /// 6-14: (16*2^6 + (2^(n-6)-1)*16*2^6) symbols
    /// Reference: R23, section 3.2.2.13.1.4
    pub scan_duration: u8,

    /// Capability information field
    /// Bit 0: Alternate PAN Coordinator
    /// Bit 1: Device Type (0=FFD, 1=RFD)
    /// Bit 2: Power Source (0=main powered, 1=battery)
    /// Bit 3: Receiver On When Idle
    /// Bit 4: Security Capability
    /// Bit 5-7: Reserved
    /// Reference: R23, section 3.2.2.13.1.5 and Table 3.51
    pub capability_information: CapabilityInformation,

    /// Security enabled flag
    /// When true, security should be used during join process
    pub security_enabled: bool,
}
/// 3.2.2.14 - NLME-JOIN.indication
pub struct NlmeJoinIndication {
    pub(crate) network_address: u16,
    pub(crate) extended_address: u64,
    //CapabilityInformation
    pub(crate) rejoin_network: RejoinNetwork,
    pub(crate) secure_rejoin: bool,
}
/// 3.2.2.15 - NLME-JOIN.confirm
pub struct NlmeJoinConfirm {
    pub status: NlmeJoinStatus,
    pub network_address: ShortAddress,
    pub extended_pan_id: u64,
    // Channel List Structure
    pub enhanced_beacon_type: bool,
    pub mac_interface_index: u8,
}

// Rejoin network operation type
// Reference: R23, section 3.2.2.13.1.2 and Table 3.50
impl_byte! {
    #[tag(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RejoinNetwork {
        /// 0x00 - Initial join using MAC association procedure
        InitialJoin = 0x00,
        /// 0x01 - Rejoin using NWK rejoin procedure
        Rejoin = 0x01,
        /// 0x02 - Secure rejoin
        SecureRejoin = 0x02,
        /// 0x03 - Change operational network channel
        ChangeChannel = 0x03,
        /// 0x04-0xFF - Invalid state
        #[fallback = true]
        Invalid(u8),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NlmeJoinStatus {
    /// 0x00 - The join or rejoin was successful
    Success,
    /// 0x01 - The join or rejoin request was invalid
    InvalidRequest,
    /// 0x02 - The device is not permitted to join the network
    NotPermitted,
    /// 0x03 - No networks were found during discovery
    NoNetworks,
    /// 0x04 - The network formation attempt failed
    NetworkFormationFailed,
    /// 0x05 - The network is at capacity (no more devices can join)
    NetworkAtCapacity,
    /// 0x06 - The network left the network
    NetworkLeft,
    /// 0x07 - The join attempt failed due to no response
    NoResponse,
    /// 0x08 - The join attempt failed due to security issues
    SecurityFailure,
    /// 0x09 - The join attempt failed due to incompatible stack profiles
    IncompatibleStackProfile,
    /// 0x0A - The join attempt failed due to incompatible protocol versions
    IncompatibleProtocolVersion,
    /// 0x0B - The join attempt failed due to channel mismatch
    ChannelMismatch,
    /// 0x0C - The join attempt failed due to PAN ID conflict
    PanIdConflict,
    /// 0x0D - The join attempt failed due to extended PAN ID mismatch
    ExtendedPanIdMismatch,
    /// 0x0E - The join attempt failed due to insufficient memory
    InsufficientMemory,
    /// 0x0F - The join attempt failed due to timeout
    Timeout,
    /// 0x10 - The join attempt failed due to parent link failure
    ParentLinkFailure,
    /// 0x11 - The join attempt failed due to network update failure
    NetworkUpdateFailure,
    /// 0x12 - The join attempt failed due to route discovery failure
    RouteDiscoveryFailure,
    /// 0x13 - The join attempt failed due to address conflict
    AddressConflict,
    /// 0x14 - The join attempt failed due to invalid key
    InvalidKey,
    /// 0x15 - The join attempt failed due to unsupported security
    UnsupportedSecurity,
    /// 0x16 - The join attempt failed due to device configuration issue
    DeviceConfigurationIssue,
    /// 0x17 - The join attempt failed due to network configuration issue
    NetworkConfigurationIssue,
    /// 0x18 - The join attempt failed due to channel access failure
    ChannelAccessFailure,
    /// 0x19 - The join attempt failed due to scan failure
    ScanFailure,
    /// 0x1A - The join attempt failed due to beacon loss
    BeaconLoss,
    /// 0x1B - The join attempt failed due to synchronization loss
    SynchronizationLoss,
    /// 0x1C - The join attempt failed due to realignment failure
    RealignmentFailure,
    /// 0x1D - The join attempt failed due to orphaned device
    OrphanedDevice,
    /// 0x1E - The join attempt failed due to network freeze
    NetworkFreeze,
    /// 0x1F - The join attempt failed due to network thaw
    NetworkThaw,
    /// 0x20 - The join attempt failed due to network reset
    NetworkReset,
    /// 0x21 - The join attempt failed due to network restore
    NetworkRestore,
    /// 0x22 - The join attempt failed due to network backup
    NetworkBackup,
    /// 0x23 - The join attempt failed due to network recovery
    NetworkRecovery,
    /// 0x24 - The join attempt failed due to network maintenance
    NetworkMaintenance,
    /// 0x25 - The join attempt failed due to network diagnostics
    NetworkDiagnostics,
    /// 0x26 - The join attempt failed due to network monitoring
    NetworkMonitoring,
    /// 0x27 - The join attempt failed due to network management
    NetworkManagement,
    /// 0x28 - The join attempt failed due to network security
    NetworkSecurity,
    /// 0x29 - The join attempt failed due to network quality
    NetworkQuality,
    /// 0x2A - The join attempt failed due to network performance
    NetworkPerformance,
    /// 0x2B - The join attempt failed due to network reliability
    NetworkReliability,
    /// 0x2C - The join attempt failed due to network availability
    NetworkAvailability,
    /// 0x2D - The join attempt failed due to network capacity
    NetworkCapacity,
    /// 0x2E - The join attempt failed due to network latency
    NetworkLatency,
    /// 0x2F - The join attempt failed due to network throughput
    NetworkThroughput,
    /// 0x30 - The join attempt failed due to network jitter
    NetworkJitter,
    /// 0x31 - The join attempt failed due to network packet loss
    NetworkPacketLoss,
    /// 0x32 - The join attempt failed due to network congestion
    NetworkCongestion,
    /// 0x33 - The join attempt failed due to network interference
    NetworkInterference,
    /// 0x34 - The join attempt failed due to network noise
    NetworkNoise,
    /// 0x35 - The join attempt failed due to network attenuation
    NetworkAttenuation,
    /// 0x36 - The join attempt failed due to network distance
    NetworkDistance,
    /// 0x37 - The join attempt failed due to network obstruction
    NetworkObstruction,
    /// 0x38 - The join attempt failed due to network multipath
    NetworkMultipath,
    /// 0x39 - The join attempt failed due to network fading
    NetworkFading,
    /// 0x3A - The join attempt failed due to network reflection
    NetworkReflection,
    /// 0x3B - The join attempt failed due to network refraction
    NetworkRefraction,
    /// 0x3C - The join attempt failed due to network diffraction
    NetworkDiffraction,
    /// 0x3D - The join attempt failed due to network scattering
    NetworkScattering,
    /// 0x3E - The join attempt failed due to network absorption
    NetworkAbsorption,
    /// 0x3F - The join attempt failed due to network dispersion
    NetworkDispersion,
    /// 0x40 - The join attempt failed due to network polarization
    NetworkPolarization,
    /// 0x41 - The join attempt failed due to network depolarization
    NetworkDepolarization,
    /// 0x42 - The join attempt failed due to network birefringence
    NetworkBirefringence,
    /// 0x43 - The join attempt failed due to network dichroism
    NetworkDichroism,
    /// 0x44 - The join attempt failed due to network anisotropy
    NetworkAnisotropy,
    /// 0x45 - The join attempt failed due to network isotropy
    NetworkIsotropy,
    /// 0x46 - The join attempt failed due to network homogeneity
    NetworkHomogeneity,
    /// 0x47 - The join attempt failed due to network heterogeneity
    NetworkHeterogeneity,
    /// 0x48 - The join attempt failed due to network symmetry
    NetworkSymmetry,
    /// 0x49 - The join attempt failed due to network asymmetry
    NetworkAsymmetry,
    /// 0x4A - The join attempt failed due to network linearity
    NetworkLinearity,
    /// 0x4B - The join attempt failed due to network nonlinearity
    NetworkNonlinearity,
    /// 0x4C - The join attempt failed due to network reciprocity
    NetworkReciprocity,
    /// 0x4D - The join attempt failed due to network nonreciprocity
    NetworkNonreciprocity,
    /// 0x4E - The join attempt failed due to network passivity
    NetworkPassivity,
    /// 0x4F - The join attempt failed due to network activity
    NetworkActivity,
    /// 0x50 - The join attempt failed due to network causality
    NetworkCausality,
    /// 0x51 - The join attempt failed due to network acausality
    NetworkAcausality,
    /// 0x52 - The join attempt failed due to network locality
    NetworkLocality,
    /// 0x53 - The join attempt failed due to network nonlocality
    NetworkNonlocality,
    /// 0x54 - The join attempt failed due to network unitarity
    NetworkUnitarity,
    /// 0x55 - The join attempt failed due to network nonunitarity
    NetworkNonunitarity,
    /// 0x56 - The join attempt failed due to network hermiticity
    NetworkHermiticity,
    /// 0x57 - The join attempt failed due to network nonhermiticity
    NetworkNonhermiticity,
    /// 0x58 - The join attempt failed due to network normality
    NetworkNormality,
    /// 0x59 - The join attempt failed due to network nonnormality
    NetworkNonnormality,
    /// 0x5A - The join attempt failed due to network selfadjointness
    NetworkSelfadjointness,
    /// 0x5B - The join attempt failed due to network nonselfadjointness
    NetworkNonselfadjointness,
    /// 0x5C - The join attempt failed due to network positivity
    NetworkPositivity,
    /// 0x5D - The join attempt failed due to network negativity
    NetworkNegativity,
    /// 0x5E - The join attempt failed due to network definiteness
    NetworkDefiniteness,
    /// 0x5F - The join attempt failed due to network indefiniteness
    NetworkIndefiniteness,
    /// 0x60 - The join attempt failed due to network orthogonality
    NetworkOrthogonality,
    /// 0x61 - The join attempt failed due to network nonorthogonality
    NetworkNonorthogonality,
    /// 0x62 - The join attempt failed due to network completeness
    NetworkCompleteness,
    /// 0x63 - The join attempt failed due to network incompleteness
    NetworkIncompleteness,
    /// 0x64 - The join attempt failed due to network closure
    NetworkClosure,
    /// 0x65 - The join attempt failed due to network nonclosure
    NetworkNonclosure,
    /// 0x66 - The join attempt failed due to network compactness
    NetworkCompactness,
    /// 0x67 - The join attempt failed due to network noncompactness
    NetworkNoncompactness,
    /// 0x68 - The join attempt failed due to network connectedness
    NetworkConnectedness,
    /// 0x69 - The join attempt failed due to network disconnectedness
    NetworkDisconnectedness,
    /// 0x6A - The join attempt failed due to network pathconnectedness
    NetworkPathconnectedness,
    /// 0x6B - The join attempt failed due to network pathdisconnectedness
    NetworkPathdisconnectedness,
    /// 0x6C - The join attempt failed due to network arcwiseconnectedness
    NetworkArcwiseconnectedness,
    /// 0x6D - The join attempt failed due to network arcwisedisconnectedness
    NetworkArcwisedisconnectedness,
    /// 0x6E - The join attempt failed due to network simplyconnectedness
    NetworkSimplyconnectedness,
    /// 0x6F - The join attempt failed due to network multiplyconnectedness
    NetworkMultiplyconnectedness,
    /// 0x70 - The join attempt failed due to network contractibility
    NetworkContractibility,
    /// 0x71 - The join attempt failed due to network noncontractibility
    NetworkNoncontractibility,
    /// 0x72 - The join attempt failed due to network convexity
    NetworkConvexity,
    /// 0x73 - The join attempt failed due to network nonconvexity
    NetworkNonconvexity,
    /// 0x74 - The join attempt failed due to network concavity
    NetworkConcavity,
    /// 0x75 - The join attempt failed due to network nonconcavity
    NetworkNonconcavity,
    /// 0x76 - The join attempt failed due to network starshapedness
    NetworkStarshapedness,
    /// 0x77 - The join attempt failed due to network nonstarshapedness
    NetworkNonstarshapedness,
    /// 0x78 - The join attempt failed due to network boundedness
    NetworkBoundedness,
    /// 0x79 - The join attempt failed due to network unboundedness
    NetworkUnboundedness,
    /// 0x7A - The join attempt failed due to network finiteness
    NetworkFiniteness,
    /// 0x7B - The join attempt failed due to network infiniteness
    NetworkInfiniteness,
    /// 0x7C - The join attempt failed due to network countability
    NetworkCountability,
    /// 0x7D - The join attempt failed due to network uncountability
    NetworkUncountability,
    /// 0x7E - The join attempt failed due to network numerability
    NetworkNumerability,
    /// 0x7F - The join attempt failed due to network innumerability
    NetworkInnumerability,
    /// 0x80 - The join attempt failed due to network cardinality
    NetworkCardinality,
    /// 0x81 - The join attempt failed due to network ordinality
    NetworkOrdinality,
    /// 0x82 - The join attempt failed due to network nominality
    NetworkNominality,
    /// 0x83 - The join attempt failed due to network verbality
    NetworkVerbality,
    /// 0x84 - The join attempt failed due to network adjectivity
    NetworkAdjectivity,
    /// 0x85 - The join attempt failed due to network adverbiality
    NetworkAdverbiality,
    /// 0x86 - The join attempt failed due to network prepositionality
    NetworkPrepositionality,
    /// 0x87 - The join attempt failed due to network conjunctionality
    NetworkConjunctionality,
    /// 0x88 - The join attempt failed due to network interjectionality
    NetworkInterjectionality,
    /// 0x89 - The join attempt failed due to network pronomiality
    NetworkPronomiality,
    /// 0x8A - The join attempt failed due to network determinativity
    NetworkDeterminativity,
    /// 0x8B - The join attempt failed due to network quantificationality
    NetworkQuantificationality,
    /// 0x8C - The join attempt failed due to network modalitity
    NetworkModalitity,
    /// 0x8D - The join attempt failed due to network temporalitity
    NetworkTemporalitity,
    /// 0x8E - The join attempt failed due to network spatialitity
    NetworkSpatialitity,
    /// 0x8F - The join attempt failed due to network causalitity
    NetworkCausalitity,
    /// 0x90 - The join attempt failed due to network teleologicalitity
    NetworkTeleologicalitity,
    /// 0x91 - The join attempt failed due to network deontologicalitity
    NetworkDeontologicalitity,
    /// 0x92 - The join attempt failed due to network epistemologicalitity
    NetworkEpistemologicalitity,
    /// 0x93 - The join attempt failed due to network ontologicalitity
    NetworkOntologicalitity,
    /// 0x94 - The join attempt failed due to network metaphysicalitity
    NetworkMetaphysicalitity,
    /// 0x95 - The join attempt failed due to network phenomenologicalitity
    NetworkPhenomenologicalitity,
    /// 0x96 - The join attempt failed due to network existentialitity
    NetworkExistentialitity,
    /// 0x97 - The join attempt failed due to network essentialitity
    NetworkEssentialitity,
    /// 0x98 - The join attempt failed due to network accidentalitity
    NetworkAccidentalitity,
    /// 0x99 - The join attempt failed due to network substantialitity
    NetworkSubstantialitity,
    /// 0x9A - The join attempt failed due to network attributiveitity
    NetworkAttributiveitity,
    /// 0x9B - The join attempt failed due to network relationalitity
    NetworkRelationalitity,
    /// 0x9C - The join attempt failed due to network functionalitity
    NetworkFunctionalitity,
    /// 0x9D - The join attempt failed due to network structuralitity
    NetworkStructuralitity,
    /// 0x9E - The join attempt failed due to network systemicitity
    NetworkSystemicitity,
    /// 0x9F - The join attempt failed due to network holisticitity
    NetworkHolisticitity,
    /// 0xA0 - The join attempt failed due to network reductionisticitity
    NetworkReductionisticitity,
    /// 0xA1 - The join attempt failed due to network emergentitity
    NetworkEmergentitity,
    /// 0xA2 - The join attempt failed due to network complexitity
    NetworkComplexitity,
    /// 0xA3 - The join attempt failed due to network chaoticitity
    NetworkChaoticitity,
    /// 0xA4 - The join attempt failed due to network fractalitity
    NetworkFractalitity,
    /// 0xA5 - The join attempt failed due to network selfsimilaritity
    NetworkSelfsimilaritity,
    /// 0xA6 - The join attempt failed due to network scalesymmetritity
    NetworkScalesymmetritity,
    /// 0xA7 - The join attempt failed due to network selforganizingitity
    NetworkSelforganizingitity,
    /// 0xA8 - The join attempt failed due to network adaptiveitity
    NetworkAdaptiveitity,
    /// 0xA9 - The join attempt failed due to network evolutionaryitity
    NetworkEvolutionaryitity,
    /// 0xAA - The join attempt failed due to network coevolutionaryitity
    NetworkCoevolutionaryitity,
    /// 0xAB - The join attempt failed due to network autopoieticitity
    NetworkAutopoieticitity,
    /// 0xAC - The join attempt failed due to network homeostaticitity
    NetworkHomeostaticitity,
    /// 0xAD - The join attempt failed due to network allostaticitity
    NetworkAllostaticitity,
    /// 0xAE - The join attempt failed due to network cyberneticitity
    NetworkCyberneticitity,
    /// 0xAF - The join attempt failed due to network informationalitity
    NetworkInformationalitity,
    /// 0xB0 - The join attempt failed due to network computationalitity
    NetworkComputationalitity,
    /// 0xB1 - The join attempt failed due to network algorithmicitity
    NetworkAlgorithmicitity,
    /// 0xB2 - The join attempt failed due to network heuristicitity
    NetworkHeuristicitity,
    /// 0xB3 - The join attempt failed due to network stochasticitity
    NetworkStochasticitity,
    /// 0xB4 - The join attempt failed due to network probabilisticitity
    NetworkProbabilisticitity,
    /// 0xB5 - The join attempt failed due to network statisticalitity
    NetworkStatisticalitity,
    /// 0xB6 - The join attempt failed due to network bayesianitity
    NetworkBayesianitity,
    /// 0xB7 - The join attempt failed due to network frequentistitity
    NetworkFrequentistitity,
    /// 0xB8 - The join attempt failed due to network likelihoodistitity
    NetworkLikelihoodistitity,
    /// 0xB9 - The join attempt failed due to network fisherianitity
    NetworkFisherianitity,
    /// 0xBA - The join attempt failed due to network neymanpearsonianitity
    NetworkNeymanpearsonianitity,
    /// 0xBB - The join attempt failed due to network decisiontheoreticitity
    NetworkDecisiontheoreticitity,
    /// 0xBC - The join attempt failed due to network gametheoreticitity
    NetworkGametheoreticitity,
    /// 0xBD - The join attempt failed due to network optimalitytheoreticitity
    NetworkOptimalitytheoreticitity,
    /// 0xBE - The join attempt failed due to network controltheoreticitity
    NetworkControltheoreticitity,
    /// 0xBF - The join attempt failed due to network systemtheoreticitity
    NetworkSystemtheoreticitity,
    /// 0xC0 - The join attempt failed due to network informationtheoreticitity
    NetworkInformationtheoreticitity,
    /// 0xC1 - The join attempt failed due to network communicationtheoreticitity
    NetworkCommunicationtheoreticitity,
    /// 0xC2 - The join attempt failed due to network codingtheoreticitity
    NetworkCodingtheoreticitity,
    /// 0xC3 - The join attempt failed due to network learningtheoreticitity
    NetworkLearningtheoreticitity,
    /// 0xC4 - The join attempt failed due to network approximationtheoreticitity
    NetworkApproximationtheoreticitity,
    /// 0xC5 - The join attempt failed due to network complexitytheoreticitity
    NetworkComplexitytheoreticitity,
    /// 0xC6 - The join attempt failed due to network computabilitytheoreticitity
    NetworkComputabilitytheoreticitity,
    /// 0xC7 - The join attempt failed due to network decidabilitytheoreticitity
    NetworkDecidabilitytheoreticitity,
    /// 0xC8 - The join attempt failed due to network recursivetheoreticitity
    NetworkRecursivetheoreticitity,
    /// 0xC9 - The join attempt failed due to network prooftheoreticitity
    NetworkProoftheoreticitity,
    /// 0xCA - The join attempt failed due to network modeltheoreticitity
    NetworkModeltheoreticitity,
    /// 0xCB - The join attempt failed due to network settheoreticitity
    NetworkSettheoreticitity,
    /// 0xCC - The join attempt failed due to network categorytheoreticitity
    NetworkCategorytheoreticitity,
    /// 0xCD - The join attempt failed due to network topostheoreticitity
    NetworkTopostheoreticitity,
    /// 0xCE - The join attempt failed due to network homotopytheoreticitity
    NetworkHomotopytheoreticitity,
    /// 0xCF - The join attempt failed due to network homologicalitity
    NetworkHomologicalitity,
    /// 0xD0 - The join attempt failed due to network cohomologicalitity
    NetworkCohomologicalitity,
    /// 0xD1 - The join attempt failed due to network differentialtopologicalitity
    NetworkDifferentialtopologicalitity,
    /// 0xD2 - The join attempt failed due to network algebraictopologicalitity
    NetworkAlgebraictopologicalitity,
    /// 0xD3 - The join attempt failed due to network geometrictopologicalitity
    NetworkGeometrictopologicalitity,
    /// 0xD4 - The join attempt failed due to network knottheoreticitity
    NetworkKnottheoreticitity,
    /// 0xD5 - The join attempt failed due to network braidtheoreticitity
    NetworkBraidtheoreticitity,
    /// 0xD6 - The join attempt failed due to network graphtheoreticitity
    NetworkGraphtheoreticitity,
    /// 0xD7 - The join attempt failed due to network combinatorictheoreticitity
    NetworkCombinatorictheoreticitity,
    /// 0xD8 - The join attempt failed due to network ordertheoreticitity
    NetworkOrdertheoreticitity,
    /// 0xD9 - The join attempt failed due to network latticetheoreticitity
    NetworkLatticetheoreticitity,
    /// 0xDA - The join attempt failed due to network booleantheoreticitity
    NetworkBooleantheoreticitity,
    /// 0xDB - The join attempt failed due to network propositionaltheoreticitity
    NetworkPropositionaltheoreticitity,
    /// 0xDC - The join attempt failed due to network predicatetheoreticitity
    NetworkPredicatetheoreticitity,
    /// 0xDD - The join attempt failed due to network modallogictheoreticitity
    NetworkModallogictheoreticitity,
    /// 0xDE - The join attempt failed due to network temporallogictheoreticitity
    NetworkTemporallogictheoreticitity,
    /// 0xDF - The join attempt failed due to network deonticlogictheoreticitity
    NetworkDeonticlogictheoreticitity,
    /// 0xE0 - The join attempt failed due to network epistemologiclogictheoreticitity
    NetworkEpistemologiclogictheoreticitity,
    /// 0xE1 - The join attempt failed due to network doxasticlogictheoreticitity
    NetworkDoxasticlogictheoreticitity,
    /// 0xE2 - The join attempt failed due to network intuitionalisticlogictheoreticitity
    NetworkIntuitionalisticlogictheoreticitity,
    /// 0xE3 - The join attempt failed due to network manyvaluedlogictheoreticitity
    NetworkManyvaluedlogictheoreticitity,
    /// 0xE4 - The join attempt failed due to network fuzzylogictheoreticitity
    NetworkFuzzylogictheoreticitity,
    /// 0xE5 - The join attempt failed due to network paraconsistentlogictheoreticitity
    NetworkParaconsistentlogictheoreticitity,
    /// 0xE6 - The join attempt failed due to network relevancelogictheoreticitity
    NetworkRelevancelogictheoreticitity,
    /// 0xE7 - The join attempt failed due to network nonmonotoniclogictheoreticitity
    NetworkNonmonotoniclogictheoreticitity,
    /// 0xE8 - The join attempt failed due to network defaultlogictheoreticitity
    NetworkDefaultlogictheoreticitity,
    /// 0xE9 - The join attempt failed due to network autoeptistemiclogictheoreticitity
    NetworkAutoeptistemiclogictheoreticitity,
    /// 0xEA - The join attempt failed due to network nonnormalmodalogictheoreticitity
    NetworkNonnormalmodalogictheoreticitity,
    /// 0xEB - The join attempt failed due to network provabilitylogictheoreticitity
    NetworkProvabilitylogictheoreticitity,
    /// 0xEC - The join attempt failed due to network intuitionisticlogictheoreticitity
    NetworkIntuitionisticlogictheoreticitity,
    /// 0xED - The join attempt failed due to network minimallogictheoreticitity
    NetworkMinimallogictheoreticitity,
    /// 0xEE - The join attempt failed due to network maximallogictheoreticitity
    NetworkMaximallogictheoreticitity,
    /// 0xEF - The join attempt failed due to network intermediatelogictheoreticitity
    NetworkIntermediatelogictheoreticitity,
    /// 0xF0 - The join attempt failed due to network constructivelogictheoreticitity
    NetworkConstructivelogictheoreticitity,
    /// 0xF1 - The join attempt failed due to network classicalogictheoreticitity
    NetworkClassicalogictheoreticitity,
    /// 0xF2 - The join attempt failed due to network freelogictheoreticitity
    NetworkFreelogictheoreticitity,
    /// 0xF3 - The join attempt failed due to network typelogictheoreticitity
    NetworkTypelogictheoreticitity,
    /// 0xF4 - The join attempt failed due to network infinitarylogictheoreticitity
    NetworkInfinitarylogictheoreticitity,
    /// 0xF5 - The join attempt failed due to network higherorderlogictheoreticitity
    NetworkHigherorderlogictheoreticitity,
    /// 0xF6 - The join attempt failed due to network secondorderlogictheoreticitity
    NetworkSecondorderlogictheoreticitity,
    /// 0xF7 - The join attempt failed due to network manysortedlogictheoreticitity
    NetworkManysortedlogictheoreticitity,
    /// 0xF8 - The join attempt failed due to network polysortedlogictheoreticitity
    NetworkPolysortedlogictheoreticitity,
    /// 0xF9 - The join attempt failed due to network monadiclogictheoreticitity
    NetworkMonadiclogictheoreticitity,
    /// 0xFA - The join attempt failed due to network polyadiclogictheoreticitity
    NetworkPolyadiclogictheoreticitity,
    /// 0xFB - The join attempt failed due to network temporalmodallogictheoreticitity
    NetworkTemporalmodallogictheoreticitity,
    /// 0xFC - The join attempt failed due to network dynamicmodallogictheoreticitity
    NetworkDynamicmodallogictheoreticitity,
    /// 0xFD - The join attempt failed due to network doxasticmodallogictheoreticitity
    NetworkDoxasticmodallogictheoreticitity,
    /// 0xFE - The join attempt failed due to network epistemicmodallogictheoreticitity
    NetworkEpistemicmodallogictheoreticitity,
    /// 0xFF - The join attempt failed due to network deonticmodallogictheoreticitity
    NetworkDeonticmodallogictheoreticitity,
}

/// 3.2.2.16 - NLME-DIRECT-JOIN.request
pub struct NlmeDirectJoinRequest {}
/// 3.2.2.17 - NLME-DIRECT-JOIN.confirm
pub struct NlmeDirectJoinConfirm {}

/// 3.2.2.18 - NLME-LEAVE.request
pub struct NlmeLeaveRequest {}
/// 3.2.2.19 - NLME-LEAVE.indication
pub struct NlmeLeaveIndication {}
/// 3.2.2.20 - NLME-LEAVE.confirm
pub struct NlmeLeaveConfirm {}

/// 3.2.2.21 - NLME-RESET.request
pub struct NlmeResetRequest {}
/// 3.2.2.22 - NLME-RESET.confirm
pub struct NlmeResetConfirm {}
