//! Core data model for `vci`: repo paths, input manifests, the input root,
//! the attestation predicate, the store format 3 objects and the record
//! frame every store reads values through ([`frame`]). See `docs/PLAN.md` and `docs/CONTRACTS.md`.
//!
//! Safety rule: **fail open**. Every function here errs towards reporting an
//! error or a mismatch, which makes the caller run the test, rather than ever
//! claiming inputs are unchanged when they might not be.

pub mod frame;
pub mod hash;
pub mod manifest;
pub mod objects;
pub mod path;
pub mod predicate;

pub mod metrics;
pub mod trace;
pub use frame::{
    BUNDLE_MEDIA_TYPE, FRAME_FIRST_LINE, Frame, FrameError, FrameSig, MAX_RECORD, SigstoreMaterial,
    VarintError, is_frame, sshsig_armor, sshsig_dearmor,
};
pub use hash::{ABSENT_HASH, blake3_hex};
pub use manifest::{
    AUTOLOAD_MARK, CasePrefixIndex, CheckoutCache, ENTRIES_ROOT_DOMAIN, EntryKind, EnvEntry,
    External, InputEntry, InputManifest, ManifestError, Mismatch, Observation, ShapeObservations,
    autoload_name, env_value_hash,
};
pub use objects::{
    DEFAULT_MIN_LAYER_ENTRIES, DecodeError, Descriptor, EXTERNALS_LAYER_VERSION, EncodeError,
    Encoded, ExternalsLayer, Hdr, LAYER_SHAPE_VERSION, LayerShape, LayeredRun, LayeredUnitRecord,
    MAX_LAYERS, ObjectId, ObjectKind, ResolvedIndices, ResolvedManifest, Run, Shape, ShapeEntry,
    State, Tables, UnitInputs, UnitRecord, check_layer_disjointness, check_layers_disjoint,
    is_layer_safe_kind, object_id,
};
pub use path::{PathError, RepoPath};
pub use predicate::{
    Context, ContextV3, LayerRef, PREDICATE_TYPE, PREDICATE_TYPE_V2, PREDICATE_TYPE_V3,
    PRIVILEGES_DIFF, PYTHON_LIBS_DIFF, Predicate, PredicateError, RUBY_LIBS_DIFF,
    ResolvedPredicate, TestResult, Toolchain, V2View, V3View, VciPredicate, VciPredicateV2,
    VciPredicateV3, sorted_compact_json, test_key,
};

#[cfg(test)]
mod manifest_tests;
