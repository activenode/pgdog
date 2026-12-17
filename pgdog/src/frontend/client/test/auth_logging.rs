//! Client authentication log tests.

use std::{
    io,
    sync::{Arc, Mutex},
};

use tracing_subscriber::fmt::MakeWriter;

use crate::{
    auth::scram::Client as ScramClient,
    expect_message,
    net::{Authentication, ErrorResponse, Parameters, Password},
};

use super::SpawnedClient;

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("log buffer lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

#[tokio::test]
async fn test_auth_error_log_includes_client_address() {
    let output = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(output.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    crate::config::load_test();
    let mut params = Parameters::default();
    params.insert("user", "pgdog");
    params.insert("database", "pgdog");

    let mut client = SpawnedClient::new_with_login(params).await;
    let client_addr = client.conn.local_addr().expect("client address");

    let challenge = expect_message!(client.read().await, Authentication);
    assert!(matches!(challenge, Authentication::Sasl(_)));

    let mut scram = ScramClient::new("pgdog", "wrong");
    client
        .send(Password::sasl_initial(
            &scram.first().expect("client first"),
        ))
        .await;
    let server_first = expect_message!(client.read().await, Authentication);
    let Authentication::SaslContinue(data) = server_first else {
        panic!("expected SASLContinue");
    };
    scram.server_first(&data).expect("server first");
    client
        .send(Password::PasswordMessage {
            response: scram.last().expect("client final"),
        })
        .await;

    let error = ErrorResponse::try_from(client.read().await).expect("auth error response");
    assert_eq!(error.code, "28000");
    client.join().await;

    let logs = String::from_utf8_lossy(&output.0.lock().expect("log buffer lock")).into_owned();
    let expected = format!("auth error: wrong password [{client_addr}]");
    assert!(
        logs.contains(&expected),
        "expected log with {expected:?}, got: {logs}"
    );
}
