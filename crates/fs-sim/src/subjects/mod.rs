//! Storage engines used to validate the simulator.
//!
//! These are not product code. Each one can be built with known durability
//! bugs, and the test suite asserts the simulator catches every one of them --
//! a simulator that never fails is indistinguishable from one that tests
//! nothing.

pub mod logkv;
