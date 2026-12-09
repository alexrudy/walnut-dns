use crate::{rr::Name, serialize::text::ParseError};
use jiff::Timestamp;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, Value, ValueRef};
use std::{ops::Deref, str};

/// Wrapper type for Name to provide SQLite trait implementations
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlName(Name);

impl From<Name> for SqlName {
    fn from(name: Name) -> Self {
        SqlName(name)
    }
}

impl From<SqlName> for Name {
    fn from(wrapper: SqlName) -> Self {
        wrapper.0
    }
}

impl Deref for SqlName {
    type Target = Name;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ToSql for SqlName {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'static>> {
        Ok(ToSqlOutput::Owned(Value::Text(self.0.to_utf8())))
    }
}

impl FromSql for SqlName {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Text(value) => {
                let name = Name::from_utf8(str::from_utf8(value).map_err(FromSqlError::other)?)
                    .map_err(FromSqlError::other)?;
                Ok(SqlName(name))
            }
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// Extension trait to add utility methods for Name
pub trait NameExt {
    /// Parse an email address for use in SOA records
    ///
    /// Converts an email address (e.g., "admin@example.com.") into the DNS name
    /// format used in SOA records (e.g., "admin.example.com."). Dots in the
    /// local part are escaped with backslashes.
    ///
    /// # Arguments
    ///
    /// * `email` - The email address to parse
    ///
    /// # Returns
    ///
    /// A DNS name suitable for use in SOA records
    ///
    /// # Errors
    ///
    /// Returns an error if the email address is invalid or cannot be parsed
    fn parse_soa_email(email: impl AsRef<str>) -> Result<Self, ParseError>
    where
        Self: Sized;
}

impl NameExt for Name {
    fn parse_soa_email(email: impl AsRef<str>) -> Result<Self, ParseError> {
        let (local_part, domain) = email
            .as_ref()
            .split_once('@')
            .ok_or_else(|| ParseError::MissingToken("@".into()))?;
        Name::from_utf8(format!("{}.{domain}", local_part.replace(".", r"\."))).map_err(Into::into)
    }
}

/// A [`Timestamp`] stored in SQLite as RFC 3339 text.
///
/// `rusqlite` only provides conversions for `jiff` 0.2, so this wrapper
/// provides them for the version of `jiff` used here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqlTimestamp(Timestamp);

impl From<Timestamp> for SqlTimestamp {
    fn from(timestamp: Timestamp) -> Self {
        SqlTimestamp(timestamp)
    }
}

impl From<SqlTimestamp> for Timestamp {
    fn from(wrapper: SqlTimestamp) -> Self {
        wrapper.0
    }
}

impl ToSql for SqlTimestamp {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'static>> {
        Ok(ToSqlOutput::Owned(Value::Text(self.0.to_string())))
    }
}

impl FromSql for SqlTimestamp {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        value
            .as_str()?
            .parse()
            .map(SqlTimestamp)
            .map_err(FromSqlError::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rr::Name;

    #[test]
    fn test_sql_name_creation() {
        let name = Name::from_utf8("example.com.").unwrap();
        let sql_name = SqlName::from(name.clone());

        assert_eq!(sql_name.to_utf8(), name.to_utf8());
    }

    #[test]
    fn test_sql_name_conversions() {
        let name = Name::from_utf8("test.example.com.").unwrap();
        let sql_name = SqlName::from(name.clone());
        let back_to_name: Name = sql_name.into();

        assert_eq!(name, back_to_name);
    }

    #[test]
    fn test_sql_name_from_name() {
        let name = Name::from_utf8("example.com.").unwrap();
        let sql_name = SqlName::from(name);

        assert!(sql_name.to_utf8().starts_with("example.com."));
    }

    #[test]
    fn test_sql_name_deref() {
        let name = Name::from_utf8("deref.test.com").unwrap();
        let sql_name = SqlName::from(name.clone());

        // Test that deref works
        assert_eq!(sql_name.to_utf8(), name.to_utf8());
        assert_eq!(&*sql_name, &name);
    }

    #[test]
    fn test_sql_name_debug() {
        let name = Name::from_utf8("debug.example.com.").unwrap();
        let sql_name = SqlName::from(name);
        let debug_str = format!("{sql_name:?}");

        assert!(debug_str.contains("SqlName"));
    }

    #[test]
    fn test_name_ext_parse_soa_email() {
        let result = Name::parse_soa_email("admin@example.com.").unwrap();
        assert!(result.to_utf8().starts_with("admin.example.com."));
    }

    #[test]
    fn test_name_ext_parse_soa_email_with_dots() {
        let result = Name::parse_soa_email("admin.user@example.com.").unwrap();
        assert!(result.to_utf8().starts_with("admin\\.user.example.com."));
    }

    #[test]
    fn test_name_ext_parse_soa_email_invalid() {
        let result = Name::parse_soa_email("not-an-email");
        assert!(result.is_err());
    }

    #[test]
    fn test_sql_name_root() {
        let root = Name::root();
        let sql_root = SqlName::from(root);
        assert_eq!(sql_root.to_utf8(), ".");
    }

    #[test]
    fn test_sql_name_clone() {
        let name = Name::from_utf8("clone.test.com").unwrap();
        let sql_name1 = SqlName::from(name);
        let sql_name2 = sql_name1.clone();

        assert_eq!(sql_name1, sql_name2);
        assert_eq!(sql_name1.to_utf8(), sql_name2.to_utf8());
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::*;

    #[test]
    fn reads_space_separated_offset_format() {
        // The format of rows written by earlier versions, which used `chrono`.
        let value = ValueRef::Text(b"2025-03-04 05:06:07.123456+00:00");
        let timestamp = Timestamp::from(SqlTimestamp::column_result(value).unwrap());
        assert_eq!(timestamp.as_microsecond(), 1_741_064_767_123_456);
    }

    #[test]
    fn round_trips_through_sqlite() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        let original = SqlTimestamp::from(Timestamp::now());
        let loaded: SqlTimestamp = connection
            .query_row("SELECT ?1", [original], |row| row.get(0))
            .unwrap();
        assert_eq!(loaded, original);
    }
}
