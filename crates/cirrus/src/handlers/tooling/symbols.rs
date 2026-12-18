//! Request and wire types for `tooling/symbols` (beta).
//
// Wire-shape provenance: every field below is named and typed on the
// "Retrieve Apex Type Information with the Symbols Resource (Beta)" page of
// the Tooling API Developer Guide (Winter '27, API 68.0):
// https://developer.salesforce.com/docs/platform/api-tooling/guide/intro-rest-resources-apex-symbols.html
// The page publishes one example response (a built-in class); the trigger,
// property, annotation and generic-type fixtures in the tests are assembled
// from the page's property tables. The resource is beta, so lists and
// scalars that the page calls nullable, or that a `compileError` stub can
// null out, read `null` as empty or `None` rather than failing the response.

use super::null_as_default;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Which group of types a [`symbols`](super::ToolingHandler::symbols) call
/// returns. Sent as the required `category` query parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ApexSymbolCategory {
    /// Standard Apex types, such as those in the `System`, `Database` and
    /// `Messaging` namespaces.
    Builtin,
    /// Custom and packaged Apex types.
    Database,
    /// Dynamic Apex types.
    Dynamic,
    /// sObject types: standard and custom objects, custom metadata types,
    /// custom settings, platform events, external objects and big objects.
    SObject,
}

impl ApexSymbolCategory {
    /// The query-parameter literal: `builtin`, `database`, `dynamic` or
    /// `sobject`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Database => "database",
            Self::Dynamic => "dynamic",
            Self::SObject => "sobject",
        }
    }
}

impl fmt::Display for ApexSymbolCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Filters for a [`symbols`](super::ToolingHandler::symbols) call.
///
/// ```
/// use cirrus::{ApexSymbolCategory, ApexSymbolsRequest};
///
/// let request = ApexSymbolsRequest::new(ApexSymbolCategory::Builtin)
///     .namespace("System")
///     .name("ApexPages");
/// assert_eq!(request.name.as_deref(), Some("ApexPages"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApexSymbolsRequest {
    /// The group of types to return.
    pub category: ApexSymbolCategory,
    /// Namespace filter, matched case-insensitively. `None` returns every
    /// namespace in the category; `Some("")` returns only the org's own
    /// namespace.
    pub namespace: Option<String>,
    /// Type-name filter, an exact case-insensitive match. A custom object
    /// is named with its `__c` suffix.
    pub name: Option<String>,
}

impl ApexSymbolsRequest {
    /// A request for every type in `category`.
    pub fn new(category: ApexSymbolCategory) -> Self {
        Self {
            category,
            namespace: None,
            name: None,
        }
    }

    /// Restricts the result to one namespace; an empty string means the
    /// org's own namespace.
    #[must_use]
    pub fn namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = Some(namespace.into());
        self
    }

    /// Restricts the result to one type name.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// Response of [`symbols`](super::ToolingHandler::symbols).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexSymbols {
    /// One entry per matching sObject, class, interface, enum or trigger.
    #[serde(default, deserialize_with = "null_as_default")]
    pub type_stubs: Vec<ApexTypeStub>,
}

/// One Apex type: an sObject, class, interface, enum or trigger, with its
/// members.
///
/// For a type in an installed package only `global` members are listed.
/// When [`compile_error`](Self::compile_error) is set, the other fields
/// can be empty.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexTypeStub {
    /// Developer name of the type.
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    /// Namespace of the type; `None` when it has none, and `""` for an
    /// sObject in the current namespace.
    #[serde(default)]
    pub namespace_prefix: Option<String>,
    /// What kind of type this is.
    #[serde(default)]
    pub kind: Option<ApexTypeKind>,
    /// Modifiers such as `public`, `global`, `virtual` or `abstract`.
    #[serde(default, deserialize_with = "null_as_default")]
    pub modifiers: Vec<String>,
    /// Annotations on the type, such as `IsTest` or `NamespaceAccessible`.
    #[serde(default, deserialize_with = "null_as_default")]
    pub annotations: Vec<ApexAnnotation>,
    /// The superclass, if any.
    #[serde(default)]
    pub super_class: Option<ApexTypeReference>,
    /// Interfaces the type implements.
    #[serde(default, deserialize_with = "null_as_default")]
    pub interfaces: Vec<ApexTypeReference>,
    /// Generic type parameters the type declares, such as `K` and `V` for
    /// `Map`; empty when it is not parameterized.
    #[serde(default, deserialize_with = "null_as_default")]
    pub type_parameters: Vec<ApexTypeReference>,
    /// Fields: for an Apex type, variables declared at type level; for an
    /// sObject, its fields.
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: Vec<ApexField>,
    /// Properties declared on the type.
    #[serde(default, deserialize_with = "null_as_default")]
    pub properties: Vec<ApexProperty>,
    /// Methods and constructors declared on the type.
    #[serde(default, deserialize_with = "null_as_default")]
    pub methods: Vec<ApexMethod>,
    /// Nested types, in the same shape.
    #[serde(default, deserialize_with = "null_as_default")]
    pub inner_types: Vec<ApexTypeStub>,
    /// For a trigger, its operations, such as `BEFORE UPDATE`; empty for
    /// any other kind.
    #[serde(default, deserialize_with = "null_as_default")]
    pub trigger_operations: Vec<String>,
    /// Documentation: usage guidance for a built-in type, ApexDoc for a
    /// custom one, the description for an sObject.
    #[serde(default)]
    pub documentation: Option<String>,
    /// For a trigger, the sObject it is defined on.
    #[serde(default)]
    pub trigger_object_type: Option<ApexTypeReference>,
    /// The compile error hit while extracting the type's symbols, if any.
    #[serde(default)]
    pub compile_error: Option<String>,
    /// Earliest installed package version containing the type, as
    /// `major.minor`; `None` outside an installed managed package.
    #[serde(default)]
    pub min_version: Option<String>,
    /// Latest installed package version containing the type, as
    /// `major.minor`; `None` outside an installed managed package.
    #[serde(default)]
    pub max_version: Option<String>,
    /// Earliest API version in which the type is available.
    #[serde(default)]
    pub min_api_version: Option<f64>,
    /// Latest API version in which the type is available.
    #[serde(default)]
    pub max_api_version: Option<f64>,
}

/// The `kind` of an [`ApexTypeStub`].
///
/// Marked `#[non_exhaustive]` so a kind Salesforce adds later can be
/// named in a minor release; a literal this version does not know
/// deserializes as [`Unknown`](Self::Unknown). Match it with a wildcard
/// arm:
///
/// ```
/// use cirrus::ApexTypeKind;
///
/// fn is_trigger(kind: ApexTypeKind) -> bool {
///     match kind {
///         ApexTypeKind::Trigger => true,
///         _ => false,
///     }
/// }
/// assert!(is_trigger(ApexTypeKind::Trigger));
/// ```
///
/// Naming every variant, `Unknown` included, does not compile outside
/// this crate:
///
/// ```compile_fail
/// use cirrus::ApexTypeKind;
///
/// fn is_trigger(kind: ApexTypeKind) -> bool {
///     match kind {
///         ApexTypeKind::Trigger => true,
///         ApexTypeKind::Class
///         | ApexTypeKind::Interface
///         | ApexTypeKind::Enum
///         | ApexTypeKind::SObject
///         | ApexTypeKind::Unknown => false,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ApexTypeKind {
    /// An Apex class.
    Class,
    /// An Apex interface.
    Interface,
    /// An Apex enum.
    Enum,
    /// An sObject type.
    #[serde(rename = "SOBJECT")]
    SObject,
    /// An Apex trigger.
    Trigger,
    /// A kind this version of the crate does not recognize.
    #[serde(other)]
    Unknown,
}

/// A reference to a type, split into namespace, name and generic
/// arguments: `List<String>` is `List` with one type parameter, `String`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexTypeReference {
    /// Namespace of the referenced type, if it has one.
    #[serde(default)]
    pub namespace_prefix: Option<String>,
    /// Name of the referenced type.
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    /// Generic type arguments; empty when the type is not parameterized.
    #[serde(default, deserialize_with = "null_as_default")]
    pub type_parameters: Vec<ApexTypeReference>,
}

/// An annotation on a type, member or parameter.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexAnnotation {
    /// Annotation name, such as `AuraEnabled`.
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    /// The annotation's parameters.
    #[serde(default, deserialize_with = "null_as_default")]
    pub parameters: Vec<ApexAnnotationParameter>,
    /// Documentation for the annotation, if available.
    #[serde(default)]
    pub documentation: Option<String>,
}

/// One parameter of an [`ApexAnnotation`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexAnnotationParameter {
    /// Parameter name.
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    /// Parameter type.
    #[serde(default, rename = "type")]
    pub type_ref: Option<ApexTypeReference>,
    /// Parameter value, as text.
    #[serde(default)]
    pub value: Option<String>,
}

/// A field: a type-level variable of an Apex type, or an sObject field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexField {
    /// Field name.
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    /// Field type.
    #[serde(default, rename = "type")]
    pub type_ref: Option<ApexTypeReference>,
    /// Field modifiers.
    #[serde(default, deserialize_with = "null_as_default")]
    pub modifiers: Vec<String>,
    /// Field annotations.
    #[serde(default, deserialize_with = "null_as_default")]
    pub annotations: Vec<ApexAnnotation>,
    /// Documentation; for an sObject field, its description.
    #[serde(default)]
    pub documentation: Option<String>,
    /// The type that declares the field when it is inherited; `None` when
    /// the enclosing type declares it.
    #[serde(default)]
    pub defining_type: Option<ApexTypeReference>,
    /// Earliest installed package version containing the field.
    #[serde(default)]
    pub min_version: Option<String>,
    /// Latest installed package version containing the field.
    #[serde(default)]
    pub max_version: Option<String>,
    /// Earliest API version in which the field is available; always
    /// `None` for a custom sObject field.
    #[serde(default)]
    pub min_api_version: Option<f64>,
    /// Latest API version in which the field is available; always `None`
    /// for a custom sObject field.
    #[serde(default)]
    pub max_api_version: Option<f64>,
}

/// A property declared on an Apex type.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexProperty {
    /// Property name.
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    /// Property type.
    #[serde(default, rename = "type")]
    pub type_ref: Option<ApexTypeReference>,
    /// Property modifiers.
    #[serde(default, deserialize_with = "null_as_default")]
    pub modifiers: Vec<String>,
    /// Property annotations.
    #[serde(default, deserialize_with = "null_as_default")]
    pub annotations: Vec<ApexAnnotation>,
    /// The `get` accessor, when the property has one.
    #[serde(default)]
    pub getter: Option<ApexAccessor>,
    /// The `set` accessor, when the property has one.
    #[serde(default)]
    pub setter: Option<ApexAccessor>,
    /// Documentation for the property, if available.
    #[serde(default)]
    pub documentation: Option<String>,
    /// The type that declares the property when it is inherited; `None`
    /// when the enclosing type declares it.
    #[serde(default)]
    pub defining_type: Option<ApexTypeReference>,
    /// Earliest installed package version containing the property.
    #[serde(default)]
    pub min_version: Option<String>,
    /// Latest installed package version containing the property.
    #[serde(default)]
    pub max_version: Option<String>,
    /// Earliest API version in which the property is available.
    #[serde(default)]
    pub min_api_version: Option<f64>,
    /// Latest API version in which the property is available.
    #[serde(default)]
    pub max_api_version: Option<f64>,
}

/// A property's `get` or `set` accessor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexAccessor {
    /// Accessor modifiers.
    #[serde(default, deserialize_with = "null_as_default")]
    pub modifiers: Vec<String>,
    /// Documentation for the accessor, if available.
    #[serde(default)]
    pub documentation: Option<String>,
}

/// A method or constructor declared on an Apex type.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexMethod {
    /// Method or constructor name.
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    /// `true` for a constructor. The wire sends `null` rather than `false`
    /// for a method, which reads as `false`.
    #[serde(default, deserialize_with = "null_as_default")]
    pub is_constructor: bool,
    /// Return type; `None` for a constructor.
    #[serde(default)]
    pub return_type: Option<ApexTypeReference>,
    /// Method modifiers.
    #[serde(default, deserialize_with = "null_as_default")]
    pub modifiers: Vec<String>,
    /// Method annotations.
    #[serde(default, deserialize_with = "null_as_default")]
    pub annotations: Vec<ApexAnnotation>,
    /// Method parameters, in order.
    #[serde(default, deserialize_with = "null_as_default")]
    pub parameters: Vec<ApexMethodParameter>,
    /// Documentation for the method, if available.
    #[serde(default)]
    pub documentation: Option<String>,
    /// The type that declares the method when it is inherited; `None`
    /// when the enclosing type declares it.
    #[serde(default)]
    pub defining_type: Option<ApexTypeReference>,
    /// Earliest installed package version containing the method.
    #[serde(default)]
    pub min_version: Option<String>,
    /// Latest installed package version containing the method.
    #[serde(default)]
    pub max_version: Option<String>,
    /// Earliest API version in which the method is available.
    #[serde(default)]
    pub min_api_version: Option<f64>,
    /// Latest API version in which the method is available.
    #[serde(default)]
    pub max_api_version: Option<f64>,
}

/// One parameter of an [`ApexMethod`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApexMethodParameter {
    /// Parameter name.
    #[serde(default, deserialize_with = "null_as_default")]
    pub name: String,
    /// Parameter type.
    #[serde(default, rename = "type")]
    pub type_ref: Option<ApexTypeReference>,
    /// Parameter annotations.
    #[serde(default, deserialize_with = "null_as_default")]
    pub annotations: Vec<ApexAnnotation>,
    /// Documentation for the parameter, if available.
    #[serde(default)]
    pub documentation: Option<String>,
}
