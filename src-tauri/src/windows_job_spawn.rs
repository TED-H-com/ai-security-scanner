//! Atomic Windows job-object process creation using `CreateProcessW` and
//! `PROC_THREAD_ATTRIBUTE_JOB_LIST`.
//!
//! Assigning a child process to a containment job after `Command::spawn` leaves
//! a short window in which a parent crash leaves the suspended child outside
//! the job. Passing `PROC_THREAD_ATTRIBUTE_JOB_LIST` in `STARTUPINFOEXW` makes
//! the Windows kernel place the child into the job atomically during process
//! creation, before `CreateProcessW` returns.

use std::ffi::{OsStr, OsString};
use std::io;
use std::process::Command;

#[cfg(windows)]
use std::fs::File;
#[cfg(windows)]
use std::io::PipeReader;
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
#[cfg(windows)]
use std::os::windows::process::ExitStatusExt;
#[cfg(windows)]
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::ExitStatus;

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn encode_windows_wide(value: &OsStr, label: &str) -> io::Result<Vec<u16>> {
    let mut wide = os_str_to_utf16(value, label)?;
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} contains an interior NUL code unit"),
        ));
    }
    wide.push(0);
    Ok(wide)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn should_pass_application_name(program: &OsStr) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        program.encode_wide().any(|unit| {
            unit == u16::from(b'\\') || unit == u16::from(b'/') || unit == u16::from(b':')
        })
    }
    #[cfg(not(windows))]
    {
        program
            .to_str()
            .is_some_and(|text| text.contains('\\') || text.contains('/') || text.contains(':'))
    }
}

/// Encodes `program` and `args` into a NUL-terminated UTF-16 command line
/// matching the Microsoft C runtime / `CommandLineToArgvW` quoting rules used
/// by Rust's `std::process::Command`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn encode_windows_command_line(
    program: &OsStr,
    args: &[OsString],
) -> io::Result<Vec<u16>> {
    let program_units = os_str_to_utf16(program, "command program")?;
    if program_units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command program contains an interior NUL code unit",
        ));
    }
    if program_units.contains(&u16::from(b'"')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command program cannot contain a double quote on Windows",
        ));
    }

    let mut command_line = Vec::with_capacity(program_units.len() + 2);
    let quote_program = program_units.is_empty()
        || program_units
            .iter()
            .any(|&unit| unit == u16::from(b' ') || unit == u16::from(b'\t'));
    if quote_program {
        command_line.push(u16::from(b'"'));
        command_line.extend_from_slice(&program_units);
        command_line.push(u16::from(b'"'));
    } else {
        command_line.extend_from_slice(&program_units);
    }

    for arg in args {
        let arg_units = os_str_to_utf16(arg, "command argument")?;
        if arg_units.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "command argument contains an interior NUL code unit",
            ));
        }
        command_line.push(u16::from(b' '));
        append_quoted_windows_arg(&mut command_line, &arg_units);
    }
    command_line.push(0);
    Ok(command_line)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn append_quoted_windows_arg(command_line: &mut Vec<u16>, arg: &[u16]) {
    let needs_quotes = arg.is_empty()
        || arg.iter().any(|&unit| {
            unit == u16::from(b' ') || unit == u16::from(b'\t') || unit == u16::from(b'"')
        });
    if !needs_quotes {
        command_line.extend_from_slice(arg);
        return;
    }

    command_line.push(u16::from(b'"'));
    let mut backslashes = 0usize;
    for &unit in arg {
        if unit == u16::from(b'\\') {
            backslashes += 1;
        } else if unit == u16::from(b'"') {
            for _ in 0..(backslashes * 2 + 1) {
                command_line.push(u16::from(b'\\'));
            }
            command_line.push(u16::from(b'"'));
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                command_line.push(u16::from(b'\\'));
            }
            command_line.push(unit);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        command_line.push(u16::from(b'\\'));
    }
    command_line.push(u16::from(b'"'));
}

/// Builds a case-insensitively sorted, double-NUL-terminated UTF-16 environment
/// block suitable for `CreateProcessW(..., CREATE_UNICODE_ENVIRONMENT, ...)`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn encode_windows_environment_block(
    entries: &[(OsString, OsString)],
) -> io::Result<Vec<u16>> {
    let mut normalized: Vec<(Vec<u16>, Vec<u16>, Vec<u16>)> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let key_units = os_str_to_utf16(key, "environment variable name")?;
        if key_units.is_empty() || key_units.contains(&0) || key_units.contains(&u16::from(b'=')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "environment variable name is empty or contains '=' or NUL",
            ));
        }
        let value_units = os_str_to_utf16(value, "environment variable value")?;
        if value_units.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "environment variable value contains an interior NUL code unit",
            ));
        }
        let sort_key = uppercase_utf16_ascii(&key_units);
        if let Some(existing) = normalized.iter_mut().find(|(k, _, _)| *k == sort_key) {
            existing.1 = key_units;
            existing.2 = value_units;
        } else {
            normalized.push((sort_key, key_units, value_units));
        }
    }
    normalized.sort_by(|left, right| left.0.cmp(&right.0));

    let mut block = Vec::new();
    for (_, key_units, value_units) in normalized {
        block.extend_from_slice(&key_units);
        block.push(u16::from(b'='));
        block.extend_from_slice(&value_units);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn resolve_command_environment(
    command: &Command,
    clear_environment: bool,
) -> Vec<(OsString, OsString)> {
    let mut env_entries: Vec<(Vec<u16>, OsString, OsString)> = Vec::new();
    if !clear_environment {
        for (key, value) in std::env::vars_os() {
            if let Ok(key_units) = os_str_to_utf16(&key, "environment variable name") {
                env_entries.push((uppercase_utf16_ascii(&key_units), key, value));
            }
        }
    }
    for (key, maybe_value) in command.get_envs() {
        let Ok(key_units) = os_str_to_utf16(key, "environment variable name") else {
            continue;
        };
        let sort_key = uppercase_utf16_ascii(&key_units);
        env_entries.retain(|(existing, _, _)| *existing != sort_key);
        if let Some(value) = maybe_value {
            env_entries.push((sort_key, key.to_os_string(), value.to_os_string()));
        }
    }
    env_entries
        .into_iter()
        .map(|(_, key, value)| (key, value))
        .collect()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn uppercase_utf16_ascii(units: &[u16]) -> Vec<u16> {
    units
        .iter()
        .map(|&unit| {
            if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
                unit - (u16::from(b'a') - u16::from(b'A'))
            } else {
                unit
            }
        })
        .collect()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn os_str_to_utf16(value: &OsStr, label: &str) -> io::Result<Vec<u16>> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let _ = label;
        Ok(value.encode_wide().collect())
    }
    #[cfg(not(windows))]
    {
        let text = value.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} is not valid UTF-8"),
            )
        })?;
        Ok(text.encode_utf16().collect())
    }
}

/// Returns true when `program` is a bare file name that must be looked up,
/// rather than a path that names its own location.
#[cfg_attr(not(windows), allow(dead_code))]
fn program_is_bare_name(program: &OsStr) -> bool {
    !program.is_empty() && !should_pass_application_name(program)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn environment_path(environment: &[(OsString, OsString)]) -> Option<&OsStr> {
    environment
        .iter()
        .find(|(key, _)| {
            key.to_str()
                .is_some_and(|key| key.eq_ignore_ascii_case("PATH"))
        })
        .map(|(_, value)| value.as_os_str())
}

/// Finds `name` (a bare program name) in `directory`, appending `exe` when the
/// name has no extension, matching Rust's `std::process::Command` lookup.
#[cfg(windows)]
fn program_in_directory(directory: &Path, name: &OsStr) -> Option<OsString> {
    use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES};

    if directory.as_os_str().is_empty() {
        return None;
    }
    let mut candidate = directory.join(name);
    if !name.as_encoded_bytes().contains(&b'.') {
        candidate.set_extension("exe");
    }
    let wide = encode_windows_wide(candidate.as_os_str(), "program path").ok()?;
    if unsafe { GetFileAttributesW(wide.as_ptr()) } == INVALID_FILE_ATTRIBUTES {
        return None;
    }
    Some(candidate.into_os_string())
}

#[cfg(windows)]
fn search_path_directories(paths: &OsStr, name: &OsStr) -> Option<OsString> {
    std::env::split_paths(paths)
        .filter(|directory| !directory.as_os_str().is_empty())
        .find_map(|directory| program_in_directory(&directory, name))
}

#[cfg(windows)]
fn system_directory(windows_directory: bool) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemDirectoryW, GetWindowsDirectoryW,
    };

    let mut buffer = vec![0u16; 1024];
    loop {
        let length = unsafe {
            if windows_directory {
                GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
            } else {
                GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
            }
        } as usize;
        if length == 0 {
            return None;
        }
        if length < buffer.len() {
            buffer.truncate(length);
            return Some(PathBuf::from(OsString::from_wide(&buffer)));
        }
        buffer = vec![0u16; length + 1];
    }
}

/// Resolves a bare program name to the executable `std::process::Command`
/// would run on Windows, so `CreateProcessW` receives it as `lpApplicationName`.
///
/// With `lpApplicationName` unset, `CreateProcessW` searches the application
/// directory, the current directory and the Windows system directories before
/// the caller's `PATH`, and it ignores the `PATH` in `lpEnvironment`. The
/// standard library instead searches the child's `PATH` first when the command
/// changed `PATH` (including after `env_clear`), and only then the application
/// directory, the system directories and the parent `PATH`. Runtime commands
/// clear their environment and pass an allowlisted `PATH`, so delegating the
/// lookup to `CreateProcessW` could run a same-named executable from the
/// Windows system directory instead of the one selected by that `PATH`.
#[cfg(windows)]
fn resolve_bare_program(
    program: &OsStr,
    environment: Option<&[(OsString, OsString)]>,
    search_child_path_first: bool,
) -> io::Result<OsString> {
    if search_child_path_first
        && let Some(paths) = environment.and_then(environment_path)
        && let Some(found) = search_path_directories(paths, program)
    {
        return Ok(found);
    }
    if let Ok(executable) = std::env::current_exe()
        && let Some(directory) = executable.parent()
        && let Some(found) = program_in_directory(directory, program)
    {
        return Ok(found);
    }
    if let Some(directory) = system_directory(false)
        && let Some(found) = program_in_directory(&directory, program)
    {
        return Ok(found);
    }
    if let Some(directory) = system_directory(true)
        && let Some(found) = program_in_directory(&directory, program)
    {
        return Ok(found);
    }
    if let Some(paths) = std::env::var_os("PATH")
        && let Some(found) = search_path_directories(&paths, program)
    {
        return Ok(found);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "program not found on the search path",
    ))
}

#[cfg(windows)]
pub(crate) struct WindowsJobSpawnSpec<'a> {
    pub(crate) program: &'a OsStr,
    pub(crate) args: &'a [OsString],
    pub(crate) environment: Option<&'a [(OsString, OsString)]>,
    pub(crate) current_dir: Option<&'a Path>,
    /// Mirrors `std::process::Command`: true when the command cleared its
    /// environment or changed `PATH`, so a bare program name is looked up in
    /// the child `PATH` before the application and system directories.
    pub(crate) search_child_path_first: bool,
    pub(crate) stdin: Option<File>,
    pub(crate) pipe_stdout: bool,
    pub(crate) pipe_stderr: bool,
}

#[cfg(windows)]
pub(crate) struct WindowsJobChild {
    process: OwnedHandle,
    initial_thread: Option<OwnedHandle>,
    #[cfg(test)]
    pid: u32,
    pub(crate) stdout: Option<PipeReader>,
    pub(crate) stderr: Option<PipeReader>,
    exit_status: Option<ExitStatus>,
}

#[cfg(windows)]
impl WindowsJobChild {
    #[cfg(test)]
    pub(crate) fn process_handle(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.process.as_raw_handle().cast()
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    /// Resumes the single initial thread created with `CREATE_SUSPENDED`.
    pub(crate) fn resume(&mut self, subject: &str) -> io::Result<()> {
        use windows_sys::Win32::System::Threading::ResumeThread;

        let thread = self.initial_thread.take().ok_or_else(|| {
            io::Error::other(format!(
                "{subject} child initial thread was already resumed or unavailable"
            ))
        })?;
        let previous_suspend_count = unsafe { ResumeThread(thread.as_raw_handle().cast()) };
        if previous_suspend_count == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        if previous_suspend_count != 1 {
            return Err(io::Error::other(format!(
                "{subject} child had unexpected suspend count {previous_suspend_count}"
            )));
        }
        Ok(())
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

        if let Some(status) = self.exit_status {
            return Ok(Some(status));
        }
        let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle().cast(), 0) };
        if wait == WAIT_TIMEOUT {
            return Ok(None);
        }
        if wait != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle().cast(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let status = ExitStatus::from_raw(code);
        self.exit_status = Some(status);
        Ok(Some(status))
    }

    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, INFINITE, WaitForSingleObject,
        };

        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        let wait = unsafe { WaitForSingleObject(self.process.as_raw_handle().cast(), INFINITE) };
        if wait != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle().cast(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let status = ExitStatus::from_raw(code);
        self.exit_status = Some(status);
        Ok(status)
    }

    pub(crate) fn kill(&mut self) -> io::Result<()> {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Threading::TerminateProcess;

        if self.exit_status.is_some() {
            return Ok(());
        }
        if unsafe { TerminateProcess(self.process.as_raw_handle().cast(), 1) } == 0 {
            let error = io::Error::last_os_error();
            if self.try_wait()?.is_some() {
                return Ok(());
            }
            // TerminateProcess returns ERROR_ACCESS_DENIED when the process is
            // already terminating (for example right after TerminateJobObject
            // initiates teardown of a suspended child, before the process
            // handle becomes signaled). CreateProcessW always grants full
            // access on self.process, so ERROR_ACCESS_DENIED here means
            // termination is already underway.
            if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                return Ok(());
            }
            return Err(error);
        }
        Ok(())
    }
}

/// Creates an anonymous Windows Job Object configured with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
#[cfg(windows)]
pub(crate) fn create_kill_on_close_job() -> io::Result<OwnedHandle> {
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };

    let raw_job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if raw_job.is_null() {
        return Err(io::Error::last_os_error());
    }
    let job = unsafe { OwnedHandle::from_raw_handle(raw_job.cast()) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let configured = unsafe {
        SetInformationJobObject(
            job.as_raw_handle().cast(),
            JobObjectExtendedLimitInformation,
            std::ptr::addr_of!(limits).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if configured == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// Clears `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on `job` so descendants that
/// outlive the direct child (such as a started managed runtime) survive when
/// the job handle is closed.
#[cfg(windows)]
pub(crate) fn clear_kill_on_close_job(job: &OwnedHandle) -> io::Result<()> {
    use windows_sys::Win32::System::JobObjects::{
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    let limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let configured = unsafe {
        SetInformationJobObject(
            job.as_raw_handle().cast(),
            JobObjectExtendedLimitInformation,
            std::ptr::addr_of!(limits).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if configured == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
struct ProcThreadAttributeList {
    _storage: Vec<usize>,
    ptr: windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST,
}

#[cfg(windows)]
impl ProcThreadAttributeList {
    fn new(attribute_count: u32) -> io::Result<Self> {
        use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
        use windows_sys::Win32::System::Threading::InitializeProcThreadAttributeList;

        let mut required_bytes = 0usize;
        let query = unsafe {
            InitializeProcThreadAttributeList(
                std::ptr::null_mut(),
                attribute_count,
                0,
                &mut required_bytes,
            )
        };
        if query == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                return Err(error);
            }
        }
        if required_bytes == 0 {
            return Err(io::Error::other(
                "InitializeProcThreadAttributeList returned an empty attribute list size",
            ));
        }
        let word_count = required_bytes.div_ceil(std::mem::size_of::<usize>()).max(1);
        let mut storage = vec![0usize; word_count];
        let ptr = storage.as_mut_ptr().cast();
        let initialized = unsafe {
            InitializeProcThreadAttributeList(ptr, attribute_count, 0, &mut required_bytes)
        };
        if initialized == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _storage: storage,
            ptr,
        })
    }

    unsafe fn update(
        &mut self,
        attribute: usize,
        value: *const core::ffi::c_void,
        size: usize,
    ) -> io::Result<()> {
        use windows_sys::Win32::System::Threading::UpdateProcThreadAttribute;

        let updated = unsafe {
            UpdateProcThreadAttribute(
                self.ptr,
                0,
                attribute,
                value,
                size,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if updated == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList;

        unsafe {
            DeleteProcThreadAttributeList(self.ptr);
        }
    }
}

#[cfg(windows)]
fn open_inheritable_nul(access: u32) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, TRUE};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let nul_name: [u16; 4] = [u16::from(b'N'), u16::from(b'U'), u16::from(b'L'), 0];
    let security = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: TRUE,
    };
    let raw = unsafe {
        CreateFileW(
            nul_name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &security,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw.cast()) })
}

#[cfg(windows)]
fn duplicate_as_inheritable(file: &File) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, TRUE};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let current = unsafe { GetCurrentProcess() };
    let mut duplicated: HANDLE = std::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            current,
            file.as_raw_handle().cast(),
            current,
            &mut duplicated,
            0,
            TRUE,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicated.cast()) })
}

#[cfg(windows)]
fn create_inheritable_output_pipe() -> io::Result<(PipeReader, OwnedHandle)> {
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

    let (reader, writer) = io::pipe()?;
    let writer_handle: OwnedHandle = writer.into();
    let ok = unsafe {
        SetHandleInformation(
            writer_handle.as_raw_handle().cast(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((reader, writer_handle))
}

/// Spawns a child process on Windows suspended and atomically assigned to
/// `job` via `CreateProcessW` + `PROC_THREAD_ATTRIBUTE_JOB_LIST`, inheriting
/// only the three explicitly prepared standard I/O handles via
/// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
#[cfg(windows)]
pub(crate) fn spawn_suspended_in_job(
    spec: WindowsJobSpawnSpec<'_>,
    job: windows_sys::Win32::Foundation::HANDLE,
) -> io::Result<WindowsJobChild> {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, TRUE};
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        EXTENDED_STARTUPINFO_PRESENT, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    // Resolve bare names ourselves so the lookup follows the child's PATH like
    // `std::process::Command`, instead of the CreateProcessW search order.
    let resolved_program = if program_is_bare_name(spec.program) {
        Some(resolve_bare_program(
            spec.program,
            spec.environment,
            spec.search_child_path_first,
        )?)
    } else {
        None
    };
    let application_program = resolved_program.as_deref().unwrap_or(spec.program);
    let app_name = if resolved_program.is_some() || should_pass_application_name(spec.program) {
        Some(encode_windows_wide(application_program, "command program")?)
    } else {
        None
    };
    let mut command_line = encode_windows_command_line(spec.program, spec.args)?;
    let env_block = match spec.environment {
        Some(entries) => Some(encode_windows_environment_block(entries)?),
        None => None,
    };
    let cwd_wide = match spec.current_dir {
        Some(dir) => Some(encode_windows_wide(dir.as_os_str(), "working directory")?),
        None => None,
    };

    let stdin_child = match spec.stdin {
        Some(ref file) => duplicate_as_inheritable(file)?,
        None => open_inheritable_nul(GENERIC_READ)?,
    };
    let (stdout_read, stdout_child) = if spec.pipe_stdout {
        let (reader, writer) = create_inheritable_output_pipe()?;
        (Some(reader), writer)
    } else {
        (None, open_inheritable_nul(GENERIC_WRITE)?)
    };
    let (stderr_read, stderr_child) = if spec.pipe_stderr {
        let (reader, writer) = create_inheritable_output_pipe()?;
        (Some(reader), writer)
    } else {
        (None, open_inheritable_nul(GENERIC_WRITE)?)
    };

    // Keep attribute values pinned on the stack until DeleteProcThreadAttributeList runs.
    let job_handle: HANDLE = job;
    let inherit_handles: [HANDLE; 3] = [
        stdin_child.as_raw_handle().cast(),
        stdout_child.as_raw_handle().cast(),
        stderr_child.as_raw_handle().cast(),
    ];

    let mut attr_list = ProcThreadAttributeList::new(2)?;
    unsafe {
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            std::ptr::addr_of!(job_handle).cast(),
            std::mem::size_of::<HANDLE>(),
        )?;
        attr_list.update(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit_handles.as_ptr().cast(),
            std::mem::size_of_val(&inherit_handles),
        )?;
    }

    let mut startup_info = STARTUPINFOEXW::default();
    startup_info.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup_info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup_info.StartupInfo.hStdInput = inherit_handles[0];
    startup_info.StartupInfo.hStdOutput = inherit_handles[1];
    startup_info.StartupInfo.hStdError = inherit_handles[2];
    startup_info.lpAttributeList = attr_list.ptr;

    let mut creation_flags = CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
    if env_block.is_some() {
        creation_flags |= CREATE_UNICODE_ENVIRONMENT;
    }

    let mut process_info = PROCESS_INFORMATION::default();
    let created = unsafe {
        CreateProcessW(
            app_name.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            TRUE,
            creation_flags,
            env_block
                .as_ref()
                .map_or(std::ptr::null(), |v| v.as_ptr().cast()),
            cwd_wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            std::ptr::addr_of!(startup_info).cast(),
            &mut process_info,
        )
    };

    // Delete the attribute list before job_handle / inherit_handles go out of scope,
    // and close the parent's copies of child standard I/O handles immediately.
    drop(attr_list);
    drop(stdin_child);
    drop(stdout_child);
    drop(stderr_child);

    if created == 0 {
        return Err(io::Error::last_os_error());
    }

    let process = unsafe { OwnedHandle::from_raw_handle(process_info.hProcess.cast()) };
    let initial_thread = unsafe { OwnedHandle::from_raw_handle(process_info.hThread.cast()) };

    Ok(WindowsJobChild {
        process,
        initial_thread: Some(initial_thread),
        #[cfg(test)]
        pid: process_info.dwProcessId,
        stdout: stdout_read,
        stderr: stderr_read,
        exit_status: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_utf16(units: &[u16]) -> String {
        String::from_utf16(units).expect("valid UTF-16")
    }

    #[test]
    fn command_line_quotes_spaces_empty_args_quotes_and_backslashes() {
        let wide = encode_windows_command_line(
            OsStr::new("C:\\Program Files\\Podman\\podman.exe"),
            &[
                OsString::from("run"),
                OsString::from(""),
                OsString::from("a b"),
                OsString::from("say \"hi\""),
                OsString::from("trail\\"),
                OsString::from("C:\\dir with space\\"),
            ],
        )
        .expect("encoded command line");
        assert_eq!(*wide.last().unwrap(), 0);
        assert_eq!(
            decode_utf16(&wide[..wide.len() - 1]),
            "\"C:\\Program Files\\Podman\\podman.exe\" run \"\" \"a b\" \"say \\\"hi\\\"\" trail\\ \"C:\\dir with space\\\\\""
        );
    }

    #[test]
    fn command_line_rejects_nul_and_quoted_program() {
        let err = encode_windows_command_line(OsStr::new("bad\"exe"), &[])
            .expect_err("quote in program must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err = encode_windows_command_line(OsStr::new("cmd.exe"), &[OsString::from("a\0b")])
            .expect_err("interior NUL in arg must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn environment_block_sorts_case_insensitively_and_deduplicates() {
        let block = encode_windows_environment_block(&[
            (OsString::from("zeta"), OsString::from("1")),
            (OsString::from("Alpha"), OsString::from("old")),
            (OsString::from("ALPHA"), OsString::from("new")),
            (OsString::from("Beta"), OsString::from("2")),
        ])
        .expect("encoded environment block");
        assert_eq!(decode_utf16(&block), "ALPHA=new\0Beta=2\0zeta=1\0\0");
    }

    #[test]
    fn empty_environment_block_is_double_nul_terminated() {
        let block = encode_windows_environment_block(&[]).expect("empty environment block");
        assert_eq!(block, vec![0, 0]);
    }

    #[test]
    fn environment_block_rejects_invalid_keys() {
        assert!(
            encode_windows_environment_block(&[(OsString::from(""), OsString::from("v"))]).is_err()
        );
        assert!(
            encode_windows_environment_block(&[(OsString::from("A=B"), OsString::from("v"))])
                .is_err()
        );
    }

    #[test]
    fn application_name_detection_distinguishes_bare_and_qualified_paths() {
        assert!(!should_pass_application_name(OsStr::new("cmd.exe")));
        assert!(!should_pass_application_name(OsStr::new("podman")));
        assert!(should_pass_application_name(OsStr::new(
            "C:\\Windows\\System32\\cmd.exe"
        )));
        assert!(should_pass_application_name(OsStr::new("./podman.exe")));
    }

    #[cfg(windows)]
    #[test]
    fn windows_spawn_in_job_attaches_atomically_before_resume() {
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        use windows_sys::core::BOOL;

        let job = create_kill_on_close_job().expect("create job");
        let mut child = spawn_suspended_in_job(
            WindowsJobSpawnSpec {
                program: OsStr::new("cmd.exe"),
                args: &[
                    OsString::from("/D"),
                    OsString::from("/C"),
                    OsString::from("exit 7"),
                ],
                environment: None,
                current_dir: None,
                search_child_path_first: false,
                stdin: None,
                pipe_stdout: false,
                pipe_stderr: false,
            },
            job.as_raw_handle().cast(),
        )
        .expect("spawn suspended inside job");

        // Prove atomic kernel-time job membership BEFORE resume.
        let mut in_job: BOOL = 0;
        let checked = unsafe {
            IsProcessInJob(
                child.process_handle(),
                job.as_raw_handle().cast(),
                &mut in_job,
            )
        };
        assert_ne!(checked, 0, "IsProcessInJob failed");
        assert_ne!(
            in_job, 0,
            "child must already belong to the job at CreateProcessW return"
        );
        assert!(child.id() > 0, "child must have a valid Windows PID");
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "child must remain suspended"
        );

        child
            .resume("windows_job_spawn test")
            .expect("resume child");
        let status = child.wait().expect("wait for child");
        assert_eq!(status.code(), Some(7));
    }

    #[cfg(windows)]
    #[test]
    fn windows_spawn_in_job_kills_suspended_child_when_job_closes_before_resume() {
        use std::time::{Duration, Instant};

        let job = create_kill_on_close_job().expect("create job");
        let mut child = spawn_suspended_in_job(
            WindowsJobSpawnSpec {
                program: OsStr::new("cmd.exe"),
                args: &[
                    OsString::from("/D"),
                    OsString::from("/C"),
                    OsString::from("exit 0"),
                ],
                environment: None,
                current_dir: None,
                search_child_path_first: false,
                stdin: None,
                pipe_stdout: false,
                pipe_stderr: false,
            },
            job.as_raw_handle().cast(),
        )
        .expect("spawn suspended inside job");

        // Dropping the job without ever resuming simulates a parent crash
        // immediately after CreateProcessW. Because the child was created
        // inside the job, KILL_ON_JOB_CLOSE must terminate it automatically.
        drop(job);

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if child.try_wait().expect("try_wait").is_some() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "suspended child did not terminate when its job handle closed"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_spawn_in_job_pipes_stdout_and_applies_custom_environment() {
        use std::io::Read;

        let job = create_kill_on_close_job().expect("create job");
        let mut env = resolve_command_environment(&Command::new("cmd.exe"), false);
        env.push((
            OsString::from("AISS_JOB_SPAWN_CHECK"),
            OsString::from("atomic-ok"),
        ));

        let mut child = spawn_suspended_in_job(
            WindowsJobSpawnSpec {
                program: OsStr::new("cmd.exe"),
                args: &[
                    OsString::from("/D"),
                    OsString::from("/C"),
                    OsString::from("echo %AISS_JOB_SPAWN_CHECK%"),
                ],
                environment: Some(&env),
                current_dir: None,
                search_child_path_first: false,
                stdin: None,
                pipe_stdout: true,
                pipe_stderr: true,
            },
            job.as_raw_handle().cast(),
        )
        .expect("spawn suspended inside job");

        child
            .resume("windows_job_spawn env test")
            .expect("resume child");
        let mut out = String::new();
        child
            .stdout
            .take()
            .expect("stdout pipe")
            .read_to_string(&mut out)
            .expect("read stdout");
        let status = child.wait().expect("wait");
        assert!(status.success());
        assert_eq!(out.trim(), "atomic-ok");
    }

    #[cfg(windows)]
    #[test]
    fn windows_clear_kill_on_close_preserves_grandchild_after_job_drop() {
        use std::io::{BufRead, BufReader};
        use std::time::Duration;
        use windows_sys::Win32::Foundation::{FALSE, WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            TerminateProcess, WaitForSingleObject,
        };
        use windows_sys::core::BOOL;

        struct GrandchildCleanupGuard {
            handle: OwnedHandle,
            reaped: bool,
        }

        impl Drop for GrandchildCleanupGuard {
            fn drop(&mut self) {
                if !self.reaped {
                    unsafe {
                        let _ = TerminateProcess(self.handle.as_raw_handle().cast(), 1);
                        let _ = WaitForSingleObject(self.handle.as_raw_handle().cast(), 5_000);
                    }
                }
            }
        }

        let job = create_kill_on_close_job().expect("create job");
        let script = concat!(
            "$psi = [System.Diagnostics.ProcessStartInfo]::new(",
            "'powershell.exe', ",
            "'-NoProfile -NonInteractive -Command Start-Sleep -Seconds 60'",
            "); ",
            "$psi.UseShellExecute = $false; ",
            "$psi.CreateNoWindow = $true; ",
            "$psi.RedirectStandardInput = $true; ",
            "$psi.RedirectStandardOutput = $true; ",
            "$psi.RedirectStandardError = $true; ",
            "$p = [System.Diagnostics.Process]::Start($psi); ",
            "$p.StandardInput.Close(); $p.StandardOutput.Close(); $p.StandardError.Close(); ",
            "Write-Output $p.Id; [Console]::Out.Flush()"
        );
        let mut child = spawn_suspended_in_job(
            WindowsJobSpawnSpec {
                program: OsStr::new("powershell.exe"),
                args: &[
                    OsString::from("-NoProfile"),
                    OsString::from("-NonInteractive"),
                    OsString::from("-Command"),
                    OsString::from(script),
                ],
                environment: None,
                current_dir: None,
                search_child_path_first: false,
                stdin: None,
                pipe_stdout: true,
                pipe_stderr: true,
            },
            job.as_raw_handle().cast(),
        )
        .expect("spawn direct child inside job");

        child
            .resume("windows_job_spawn preserve_descendants test")
            .expect("resume direct child");
        // Read only the PID line. The grandchild can inherit the stdout and
        // stderr pipe write handles, so waiting for EOF with read_to_string
        // would block until the grandchild's own sleep ends and it exits.
        // read_line returns as soon as the direct child prints the PID.
        let mut out = String::new();
        let stdout = child.stdout.take().expect("stdout pipe");
        BufReader::new(stdout)
            .read_line(&mut out)
            .expect("read grandchild PID line");
        let status = child.wait().expect("wait for direct child");
        assert!(
            status.success(),
            "direct child failed ({status:?}); stdout={out:?}"
        );

        let grandchild_pid: u32 = out
            .trim()
            .parse()
            .unwrap_or_else(|e| panic!("invalid grandchild PID {out:?}: {e}"));
        let raw_grandchild = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                FALSE,
                grandchild_pid,
            )
        };
        assert!(
            !raw_grandchild.is_null(),
            "OpenProcess({grandchild_pid}) failed: {}",
            io::Error::last_os_error()
        );
        let mut grandchild = GrandchildCleanupGuard {
            handle: unsafe { OwnedHandle::from_raw_handle(raw_grandchild.cast()) },
            reaped: false,
        };

        // Confirm the grandchild inherited job membership before clearing KILL_ON_JOB_CLOSE.
        let mut in_job: BOOL = 0;
        let checked = unsafe {
            IsProcessInJob(
                grandchild.handle.as_raw_handle().cast(),
                job.as_raw_handle().cast(),
                &mut in_job,
            )
        };
        assert_ne!(checked, 0, "IsProcessInJob failed for grandchild");
        assert_ne!(in_job, 0, "grandchild must belong to the containment job");

        clear_kill_on_close_job(&job).expect("clear KILL_ON_JOB_CLOSE on job");
        drop(job);

        // Wait briefly after closing the job handle to verify the grandchild stays alive.
        std::thread::sleep(Duration::from_millis(500));
        let wait_after_drop =
            unsafe { WaitForSingleObject(grandchild.handle.as_raw_handle().cast(), 0) };
        assert_eq!(
            wait_after_drop, WAIT_TIMEOUT,
            "grandchild must remain alive after direct child exits and job handle drops"
        );

        // Cleanly terminate and reap the grandchild so no orphan remains on CI runners.
        let terminated = unsafe { TerminateProcess(grandchild.handle.as_raw_handle().cast(), 0) };
        assert_ne!(
            terminated,
            0,
            "TerminateProcess failed for grandchild: {}",
            io::Error::last_os_error()
        );
        let reaped =
            unsafe { WaitForSingleObject(grandchild.handle.as_raw_handle().cast(), 5_000) };
        assert_eq!(
            reaped, WAIT_OBJECT_0,
            "grandchild did not exit after TerminateProcess"
        );
        grandchild.reaped = true;
    }

    #[test]
    fn child_path_lookup_is_case_insensitive_and_optional() {
        let env = vec![
            (OsString::from("SystemRoot"), OsString::from("root")),
            (OsString::from("Path"), OsString::from("child-path")),
        ];
        assert_eq!(environment_path(&env), Some(OsStr::new("child-path")));
        assert_eq!(environment_path(&env[..1]), None);
        assert!(program_is_bare_name(OsStr::new("docker")));
        assert!(!program_is_bare_name(OsStr::new("")));
        assert!(!program_is_bare_name(OsStr::new("tools/docker")));
    }
}
