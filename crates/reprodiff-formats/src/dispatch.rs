//! Dispatcher that selects among format comparators.
//!
//! [`LocalDispatcher`] wraps the core [`Engine`] with every format handler
//! registered. Prefer [`crate::default_engine`] for new call sites.

use reprodiff_core::{
    Artifact, Budget, Comparator, CompareError, CompareOptions, DiffNode, Dispatcher, Engine,
    ResourceLimits,
};

/// Dispatcher over archive, executable, structured-text, and fallback
/// comparators.
pub struct LocalDispatcher {
    engine: Engine,
}

impl Default for LocalDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalDispatcher {
    /// Creates a dispatcher with every format comparator registered.
    pub fn new() -> Self {
        LocalDispatcher {
            engine: crate::default_engine(),
        }
    }

    /// Adds a comparator before the built-in byte fallback.
    pub fn register(&mut self, comparator: Box<dyn Comparator>) {
        self.engine.register(comparator);
    }

    /// Names of registered comparators, in registration order.
    pub fn names(&self) -> Vec<&'static str> {
        self.engine.comparator_names()
    }

    /// Name of the comparator that would be selected for this pair.
    pub fn select(&self, left: &Artifact<'_>, right: &Artifact<'_>) -> Option<&'static str> {
        self.engine
            .select(left, right)
            .map(|i| self.engine.comparator_names()[i])
    }

    /// Compares two in-memory artifacts.
    pub fn compare_bytes(
        &self,
        left: Artifact<'_>,
        right: Artifact<'_>,
        options: &CompareOptions,
    ) -> Result<DiffNode, CompareError> {
        self.engine.compare_bytes(left, right, options)
    }

    /// Compares with explicit limits.
    pub fn compare_with_limits(
        &self,
        left: Artifact<'_>,
        right: Artifact<'_>,
        limits: ResourceLimits,
    ) -> Result<DiffNode, CompareError> {
        self.compare_bytes(left, right, &CompareOptions { limits })
    }
}

impl Dispatcher for LocalDispatcher {
    fn compare_nested(
        &self,
        budget: &mut Budget,
        depth: u32,
        left: Artifact<'_>,
        right: Artifact<'_>,
    ) -> Result<DiffNode, CompareError> {
        self.engine.compare_nested(budget, depth, left, right)
    }
}

/// Compares two in-memory artifacts with every format comparator registered.
pub fn compare_bytes(
    left: Artifact<'_>,
    right: Artifact<'_>,
    options: &CompareOptions,
) -> Result<DiffNode, CompareError> {
    crate::default_engine().compare_bytes(left, right, options)
}
