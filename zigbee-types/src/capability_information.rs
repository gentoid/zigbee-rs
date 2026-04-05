use byte::TryRead;
use byte::TryWrite;
use ieee802154::mac::command;
use zigbee_macros::impl_byte;

use crate::capability_information::capability::DeviceType;
use crate::capability_information::capability::PowerSource;

impl_byte! {
    /// Capability Information field for Rejoin Request
    /// See Zigbee spec, Section 3.4.3.5.1.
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

impl From<CapabilityInformation> for command::CapabilityInformation {
    fn from(cap: CapabilityInformation) -> Self {
        command::CapabilityInformation {
            full_function_device: cap.device_type == DeviceType::Router,
            mains_power: cap.power_source == PowerSource::MainPowered,
            idle_receive: cap.receiver_on_when_idle,
            frame_protection: cap.security_capability,
            allocate_address: cap.allocate_address,
        }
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
