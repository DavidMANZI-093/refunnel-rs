// `emit` must be public so macros can expand to it at the call site.
#[doc(hidden)]
pub fn emit(level: &str, msg: String) {
    match level {
        "warn" => eprintln!("WARN: {msg}"),
        "debug" => eprintln!("DEBUG: {msg}"),
        "trace" => eprintln!("TRACE: {msg}"),
        "error" => eprintln!("ERROR: {msg}"),
        "info" => eprintln!("{msg}"),
        unk => unreachable!("emit with unknown log level '{unk}'"),
    }
}

#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => {
        $crate::utils::logger::emit("info", ::std::format!($($arg)*))
    };
}

#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => {
        $crate::utils::logger::emit("warn", ::std::format!($($arg)*))
    };
}

#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => {
        $crate::utils::logger::emit("error", ::std::format!($($arg)*))
    };
}

#[macro_export]
macro_rules! debug {
    ($($arg:tt)*) => {
        $crate::utils::logger::emit("debug", ::std::format!($($arg)*))
    };
}

#[macro_export]
macro_rules! trace {
    ($($arg:tt)*) => {
        $crate::utils::logger::emit("trace", ::std::format!($($arg)*))
    };
}
