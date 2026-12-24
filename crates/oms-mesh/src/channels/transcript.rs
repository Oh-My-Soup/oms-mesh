//! The durable transcript of all channels, in an SQLite database that only the user can read.
//!
//! A channel message is stored before anybody receives it. After a restart the channels are there
//! again with their latest messages, and older ones can still be read. Messages to one member are
//! not stored.

use std::{io::ErrorKind, path::Path, sync::Arc, time::Duration};

use oms_platform_user::private;
use rusqlite::{Connection, params};

use super::{BusMessage, SCROLLBACK_BYTES, SCROLLBACK_CAPACITY};
use crate::{
    address::ChannelName, data_dir::check_private, error::MeshError, roster::ChannelRecord,
};

const SCHEMA_VERSION: i64 = 1;
/// Messages of one channel that stay in the database.
const KEPT_PER_CHANNEL: u64 = 20_000;
/// How long to wait for another program that has the database open, such as a backup.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Ends of the names of the files next to the database in which SQLite keeps messages too.
const SIDE_FILES: [&str; 2] = ["-wal", "-shm"];

/// A channel as it was when the program ended.
#[derive(Debug)]
pub(super) struct StoredChannel {
    pub(super) record: ChannelRecord,
    pub(super) last_seq: u64,
    pub(super) messages: Vec<Arc<BusMessage>>,
}

#[derive(Debug)]
pub(super) struct Transcript {
    database: Connection,
}

impl Transcript {
    /// Opens the database, or creates it as a private file, and reads all channels. Fails if other
    /// users can access one of its files.
    pub(super) fn open(path: &Path) -> Result<(Self, Vec<StoredChannel>), MeshError> {
        // SQLite would create the file with the permissions that the umask leaves.
        drop(private::open_or_create_file(path)?);
        check_files(path)?;
        let mut database = Connection::open(path)?;
        database.busy_timeout(BUSY_TIMEOUT)?;
        let mode: String =
            database.pragma_update_and_check(None, "journal_mode", "wal", |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(MeshError::invalid(
                "transcript",
                format!("its file system does not support a write-ahead log ({mode})"),
            ));
        }
        database.pragma_update(None, "synchronous", "full")?;
        create_tables(&mut database)?;
        // On Windows the files that SQLite has created by now follow the rules of the directory.
        check_files(path)?;
        let transcript = Self { database };
        let channels = transcript.load(SCROLLBACK_BYTES)?;
        Ok((transcript, channels))
    }

    /// Reads all channels. Each gets the same share of `bytes` for its latest messages.
    fn load(&self, bytes: usize) -> Result<Vec<StoredChannel>, MeshError> {
        let mut statement = self
            .database
            .prepare("SELECT record FROM channels ORDER BY name")?;
        let records = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        let share = bytes.checked_div(records.len()).unwrap_or(0);
        records
            .iter()
            .map(|text| {
                let record: ChannelRecord = from_json(text)?;
                let messages = self.latest(&record.name, share)?;
                let last_seq = messages
                    .last()
                    .and_then(|message| message.channel_seq)
                    .unwrap_or(0);
                Ok(StoredChannel {
                    record,
                    last_seq,
                    messages,
                })
            })
            .collect()
    }

    /// The latest messages that fit into `bytes` as they are stored. The very last one is always
    /// there, because the next number in the channel follows from it.
    fn latest(
        &self,
        channel: &ChannelName,
        bytes: usize,
    ) -> Result<Vec<Arc<BusMessage>>, MeshError> {
        let mut statement = self.database.prepare_cached(
            "SELECT message FROM messages WHERE channel = ?1 ORDER BY seq DESC LIMIT ?2",
        )?;
        let mut rows = statement.query(params![channel.as_str(), column(SCROLLBACK_CAPACITY)?])?;
        let mut left = bytes;
        let mut messages = Vec::new();
        while let Some(row) = rows.next()? {
            let text: String = row.get(0)?;
            if text.len() > left && !messages.is_empty() {
                break;
            }
            left = left.saturating_sub(text.len());
            messages.push(Arc::new(from_json(&text)?));
        }
        messages.reverse();
        Ok(messages)
    }

    /// The oldest messages after number `since`.
    pub(super) fn page(
        &self,
        channel: &ChannelName,
        since: u64,
        limit: usize,
    ) -> Result<Vec<Arc<BusMessage>>, MeshError> {
        let mut statement = self.database.prepare_cached(
            "SELECT message FROM messages WHERE channel = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![channel.as_str(), column(since)?, column(limit)?],
            |row| row.get::<_, String>(0),
        )?;
        rows.map(|row| from_json(&row?).map(Arc::new)).collect()
    }

    /// Stores a message that has its number in the channel. It survives a power failure once this
    /// returns.
    pub(super) fn append(
        &mut self,
        channel: &ChannelName,
        seq: u64,
        message: &BusMessage,
    ) -> Result<(), MeshError> {
        let json = serde_json::to_string(message)
            .map_err(|error| MeshError::malformed("message", &error))?;
        let transaction = self.database.transaction()?;
        transaction
            .prepare_cached("INSERT INTO messages (channel, seq, message) VALUES (?1, ?2, ?3)")?
            .execute(params![channel.as_str(), column(seq)?, json])?;
        if let Some(outdated) = seq.checked_sub(KEPT_PER_CHANNEL) {
            transaction
                .prepare_cached("DELETE FROM messages WHERE channel = ?1 AND seq <= ?2")?
                .execute(params![channel.as_str(), column(outdated)?])?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Stores what is known about a channel apart from its messages, and deletes the channels that
    /// have made room for it.
    pub(super) fn save_channel(
        &mut self,
        record: &ChannelRecord,
        forgotten: &[ChannelName],
    ) -> Result<(), MeshError> {
        let json = serde_json::to_string(record)
            .map_err(|error| MeshError::malformed("channel", &error))?;
        let transaction = self.database.transaction()?;
        for name in forgotten {
            transaction.execute("DELETE FROM messages WHERE channel = ?1", [name.as_str()])?;
            transaction.execute("DELETE FROM channels WHERE name = ?1", [name.as_str()])?;
        }
        transaction.execute(
            "INSERT INTO channels (name, record) VALUES (?1, ?2) \
             ON CONFLICT (name) DO UPDATE SET record = excluded.record",
            params![record.name.as_str(), json],
        )?;
        transaction.commit()?;
        Ok(())
    }
}

/// Fails if other users can access the database or a file next to it that belongs to it.
fn check_files(path: &Path) -> Result<(), MeshError> {
    check_private(path)?;
    for ending in SIDE_FILES {
        let mut side_file = path.as_os_str().to_owned();
        side_file.push(ending);
        match check_private(Path::new(&side_file)) {
            Err(MeshError::Io(error)) if error.kind() == ErrorKind::NotFound => {}
            checked => checked?,
        }
    }
    Ok(())
}

fn create_tables(database: &mut Connection) -> Result<(), MeshError> {
    let transaction = database.transaction()?;
    let version: i64 = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match version {
        SCHEMA_VERSION => return Ok(()),
        0 => {}
        _ => {
            return Err(MeshError::invalid(
                "transcript",
                format!("version {version} of its format is not supported"),
            ));
        }
    }
    transaction.execute_batch(
        "CREATE TABLE channels (
            name TEXT PRIMARY KEY,
            record TEXT NOT NULL
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE messages (
            channel TEXT NOT NULL,
            seq INTEGER NOT NULL,
            message TEXT NOT NULL,
            PRIMARY KEY (channel, seq)
        ) STRICT, WITHOUT ROWID;",
    )?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(())
}

/// SQLite stores signed numbers.
fn column(number: impl TryInto<i64>) -> Result<i64, MeshError> {
    number
        .try_into()
        .map_err(|_| MeshError::malformed("transcript", "a number is too large"))
}

fn from_json<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, MeshError> {
    serde_json::from_str(text).map_err(|error| MeshError::malformed("transcript", &error))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::{
        address::{MemberAddress, MemberId},
        channels::{Destination, MessageId},
        identity::MeshIdentity,
        protocol::MessageFlags,
    };

    fn author() -> MemberAddress {
        MemberAddress::new(
            MeshIdentity::from_secret_bytes(&[1; 32]).node_id(),
            MemberId::main(),
        )
    }

    fn channel(name: &str) -> ChannelRecord {
        ChannelRecord {
            name: name.parse().unwrap(),
            topic: "topic".parse().unwrap(),
            created_by: author(),
            created_at_ms: 1,
            archived: false,
        }
    }

    fn message(channel: &ChannelRecord, seq: u64) -> BusMessage {
        BusMessage {
            id: MessageId::new(&author().node, 1, seq),
            from: author(),
            to: Destination::Channel(channel.name.clone()),
            body: format!("message {seq}").parse().unwrap(),
            reply_to: None,
            flags: MessageFlags::default(),
            mentions: Vec::new(),
            sent_at_ms: seq,
            channel_seq: Some(seq),
        }
    }

    #[test]
    fn channels_come_back_with_their_latest_messages_and_older_ones_can_be_read() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("transcript.db");
        let ops = channel("ops");
        let count = u64::try_from(SCROLLBACK_CAPACITY).unwrap() + 10;
        {
            let (mut transcript, channels) = Transcript::open(&path).unwrap();
            assert!(channels.is_empty());
            transcript.save_channel(&ops, &[]).unwrap();
            for seq in 1..=count {
                let message = message(&ops, seq);
                transcript.append(&ops.name, seq, &message).unwrap();
            }
        }
        let (transcript, channels) = Transcript::open(&path).unwrap();
        let [stored] = &channels[..] else {
            panic!("one channel was stored, not {}", channels.len());
        };
        assert_eq!((&stored.record, stored.last_seq), (&ops, count));
        assert_eq!(stored.messages.len(), SCROLLBACK_CAPACITY);
        assert_eq!(*stored.messages[0], message(&ops, 11));
        let page = transcript.page(&ops.name, 3, 2).unwrap();
        let times: Vec<_> = page.iter().map(|message| message.sent_at_ms).collect();
        assert_eq!(times, [4, 5]);
    }

    #[test]
    fn long_messages_do_not_fill_the_memory_at_the_start() {
        let dir = TempDir::new().unwrap();
        let (mut transcript, _) = Transcript::open(&dir.path().join("transcript.db")).unwrap();
        for name in ["dev", "ops"] {
            let channel = channel(name);
            transcript.save_channel(&channel, &[]).unwrap();
            for seq in 1..=5 {
                let message = message(&channel, seq);
                transcript.append(&channel.name, seq, &message).unwrap();
            }
        }
        let size = serde_json::to_string(&message(&channel("ops"), 5))
            .unwrap()
            .len();
        let numbers = |bytes| {
            let channels = transcript.load(bytes).unwrap();
            channels.into_iter().map(|stored| {
                let numbers: Vec<_> = stored.messages.iter().map(|one| one.sent_at_ms).collect();
                (stored.last_seq, numbers)
            })
        };
        assert!(numbers(size * 4).eq([(5, vec![4, 5]), (5, vec![4, 5])]));
        assert!(numbers(0).eq([(5, vec![5]), (5, vec![5])]));
    }

    #[test]
    fn a_number_is_never_used_twice() {
        let dir = TempDir::new().unwrap();
        let (mut transcript, _) = Transcript::open(&dir.path().join("transcript.db")).unwrap();
        let ops = channel("ops");
        transcript.append(&ops.name, 1, &message(&ops, 1)).unwrap();
        assert!(transcript.append(&ops.name, 1, &message(&ops, 1)).is_err());
        let other = channel("other");
        transcript
            .append(&other.name, 1, &message(&other, 1))
            .unwrap();
    }

    #[test]
    fn a_channel_that_makes_room_is_gone_with_its_messages() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("transcript.db");
        let (old, new) = (channel("old"), channel("new"));
        {
            let (mut transcript, _) = Transcript::open(&path).unwrap();
            transcript.save_channel(&old, &[]).unwrap();
            transcript.append(&old.name, 1, &message(&old, 1)).unwrap();
            transcript
                .save_channel(&new, std::slice::from_ref(&old.name))
                .unwrap();
        }
        let (transcript, channels) = Transcript::open(&path).unwrap();
        let names: Vec<_> = channels.iter().map(|stored| &stored.record.name).collect();
        assert_eq!(names, [&new.name]);
        assert_eq!(transcript.page(&old.name, 0, 10).unwrap().len(), 0);
    }

    #[test]
    fn a_database_of_a_newer_version_is_left_alone() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("transcript.db");
        drop(Transcript::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", 99)
            .unwrap();
        let error = Transcript::open(&path).unwrap_err();
        assert!(error.to_string().contains("version 99"), "{error}");
    }

    /// A copy of a data directory often has the permissions of new files.
    #[cfg(unix)]
    #[test]
    fn a_transcript_that_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("transcript.db");
        let open_transcript = Transcript::open(&path).unwrap();
        for name in ["transcript.db", "transcript.db-wal", "transcript.db-shm"] {
            let file = dir.path().join(name);
            let set_mode = |mode| {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            set_mode(0o644);
            let error = Transcript::open(&path).unwrap_err().to_string();
            let command = format!("chmod go= '{}'", file.display());
            assert!(error.ends_with(&command), "{error}");
            set_mode(0o600);
        }
        drop(open_transcript);
        drop(Transcript::open(&path).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn nobody_else_can_read_the_transcript() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("transcript.db");
        let (mut transcript, _) = Transcript::open(&path).unwrap();
        let ops = channel("ops");
        transcript.append(&ops.name, 1, &message(&ops, 1)).unwrap();
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let entry = entry.unwrap();
            let mode = entry.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{:?}", entry.path());
        }
    }
}
