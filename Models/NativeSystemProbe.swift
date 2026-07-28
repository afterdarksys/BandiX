import Foundation
import Darwin

/// A read-only view of process state returned directly by Darwin's libproc API.
struct NativeProcessSnapshot: Sendable {
    let pid: pid_t
    let parentPID: pid_t
    let userID: uid_t
    let name: String
    let executablePath: String?
    let startedAt: Date
    let residentBytes: UInt64
    let virtualBytes: UInt64
    let threadCount: Int

    var runningTime: TimeInterval {
        max(0, Date().timeIntervalSince(startedAt))
    }
}

/// A TCP socket attributed to the process that owns its file descriptor.
struct NativeTCPSocket: Sendable, Hashable {
    enum State: Int32, Sendable {
        case closed = 0
        case listen = 1
        case synSent = 2
        case synReceived = 3
        case established = 4
        case closeWait = 5
        case finWait1 = 6
        case closing = 7
        case lastAck = 8
        case finWait2 = 9
        case timeWait = 10
        case reserved = 11

        var displayName: String {
            switch self {
            case .closed: return "CLOSED"
            case .listen: return "LISTEN"
            case .synSent: return "SYN_SENT"
            case .synReceived: return "SYN_RECEIVED"
            case .established: return "ESTABLISHED"
            case .closeWait: return "CLOSE_WAIT"
            case .finWait1: return "FIN_WAIT_1"
            case .closing: return "CLOSING"
            case .lastAck: return "LAST_ACK"
            case .finWait2: return "FIN_WAIT_2"
            case .timeWait: return "TIME_WAIT"
            case .reserved: return "RESERVED"
            }
        }
    }

    let pid: pid_t
    let processName: String
    let localAddress: String
    let localPort: UInt16
    let remoteAddress: String
    let remotePort: UInt16
    let state: State

    var localEndpoint: String {
        Self.endpoint(address: localAddress, port: localPort)
    }

    var remoteEndpoint: String {
        Self.endpoint(address: remoteAddress, port: remotePort)
    }

    private static func endpoint(address: String, port: UInt16) -> String {
        address.contains(":") ? "[\(address)]:\(port)" : "\(address):\(port)"
    }
}

struct NativeSystemSnapshot: Sendable {
    let processes: [NativeProcessSnapshot]
    let tcpSockets: [NativeTCPSocket]
}

enum NativeSystemProbe {
    private static let pathBufferSize = Int(MAXPATHLEN) * 4

    static func snapshot() -> NativeSystemSnapshot {
        let processList = processes()
        return NativeSystemSnapshot(
            processes: processList,
            tcpSockets: processList.flatMap { tcpSockets(for: $0) }
        )
    }

    static func processes() -> [NativeProcessSnapshot] {
        processIDs().compactMap(process)
    }

    static func process(_ pid: pid_t) -> NativeProcessSnapshot? {
        // BSD identity is commonly available even when macOS denies resource
        // counters for a protected process, so query the two flavors separately.
        var bsdInfo = proc_bsdinfo()
        let bsdInfoSize = MemoryLayout<proc_bsdinfo>.size
        let bsdBytesRead = withUnsafeMutablePointer(to: &bsdInfo) {
            proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, $0, Int32(bsdInfoSize))
        }

        guard bsdBytesRead == bsdInfoSize else {
            return nil
        }

        var taskInfo = proc_taskinfo()
        let taskInfoSize = MemoryLayout<proc_taskinfo>.size
        _ = withUnsafeMutablePointer(to: &taskInfo) {
            proc_pidinfo(pid, PROC_PIDTASKINFO, 0, $0, Int32(taskInfoSize))
        }

        let path = executablePath(pid: pid)
        let registeredName = cString(from: bsdInfo.pbi_name)
        let commandName = cString(from: bsdInfo.pbi_comm)
        let pathName = path.map { URL(fileURLWithPath: $0).lastPathComponent }
        let name = !registeredName.isEmpty
            ? registeredName
            : (!commandName.isEmpty ? commandName : pathName ?? "pid-\(pid)")

        return NativeProcessSnapshot(
            pid: pid,
            parentPID: pid_t(bsdInfo.pbi_ppid),
            userID: bsdInfo.pbi_uid,
            name: name,
            executablePath: path,
            startedAt: Date(timeIntervalSince1970: TimeInterval(bsdInfo.pbi_start_tvsec)),
            residentBytes: taskInfo.pti_resident_size,
            virtualBytes: taskInfo.pti_virtual_size,
            threadCount: Int(taskInfo.pti_threadnum)
        )
    }

    static func executablePath(pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: pathBufferSize)
        let bytesWritten = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard bytesWritten > 0 else {
            return nil
        }
        return String(cString: buffer)
    }

    static func tcpSockets() -> [NativeTCPSocket] {
        processes().flatMap { tcpSockets(for: $0) }
    }

    static func tcpSockets(pid: pid_t) -> [NativeTCPSocket] {
        guard let process = process(pid) else {
            return []
        }
        return tcpSockets(for: process)
    }

    static func openFilePaths(pid: pid_t, limit: Int = 200) -> [String] {
        fileDescriptors(pid: pid).lazy
            .filter { $0.proc_fdtype == PROX_FDTYPE_VNODE }
            .compactMap { descriptor -> String? in
                var info = vnode_fdinfowithpath()
                let expectedSize = MemoryLayout<vnode_fdinfowithpath>.size
                let bytesRead = withUnsafeMutablePointer(to: &info) {
                    proc_pidfdinfo(pid, descriptor.proc_fd, PROC_PIDFDVNODEPATHINFO, $0, Int32(expectedSize))
                }
                guard bytesRead == expectedSize else {
                    return nil
                }
                let path = cString(from: info.pvip.vip_path)
                return path.isEmpty ? nil : path
            }
            .prefix(limit)
            .map { $0 }
    }

    private static func processIDs() -> [pid_t] {
        let requiredBytes = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard requiredBytes > 0 else {
            return []
        }

        // Leave headroom for processes created between the sizing and data calls.
        var pids = [pid_t](repeating: 0, count: (Int(requiredBytes) / MemoryLayout<pid_t>.stride) + 32)
        let capacity = pids.count * MemoryLayout<pid_t>.stride
        let bytesWritten = pids.withUnsafeMutableBytes {
            proc_listpids(UInt32(PROC_ALL_PIDS), 0, $0.baseAddress, Int32(capacity))
        }
        guard bytesWritten > 0 else {
            return []
        }

        return pids.prefix(Int(bytesWritten) / MemoryLayout<pid_t>.stride).filter { $0 > 0 }
    }

    private static func fileDescriptors(pid: pid_t) -> [proc_fdinfo] {
        let requiredBytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard requiredBytes > 0 else {
            return []
        }

        var descriptors = [proc_fdinfo](
            repeating: proc_fdinfo(),
            count: (Int(requiredBytes) / MemoryLayout<proc_fdinfo>.stride) + 16
        )
        let capacity = descriptors.count * MemoryLayout<proc_fdinfo>.stride
        let bytesWritten = descriptors.withUnsafeMutableBytes {
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32(capacity))
        }
        guard bytesWritten > 0 else {
            return []
        }

        return Array(descriptors.prefix(Int(bytesWritten) / MemoryLayout<proc_fdinfo>.stride))
    }

    private static func tcpSockets(for process: NativeProcessSnapshot) -> [NativeTCPSocket] {
        fileDescriptors(pid: process.pid).compactMap { descriptor in
            guard descriptor.proc_fdtype == PROX_FDTYPE_SOCKET else {
                return nil
            }

            var info = socket_fdinfo()
            let expectedSize = MemoryLayout<socket_fdinfo>.size
            let bytesRead = withUnsafeMutablePointer(to: &info) {
                proc_pidfdinfo(
                    process.pid,
                    descriptor.proc_fd,
                    PROC_PIDFDSOCKETINFO,
                    $0,
                    Int32(expectedSize)
                )
            }
            guard bytesRead == expectedSize,
                  info.psi.soi_family == AF_INET || info.psi.soi_family == AF_INET6,
                  info.psi.soi_protocol == IPPROTO_TCP,
                  info.psi.soi_kind == SOCKINFO_TCP,
                  let state = NativeTCPSocket.State(rawValue: info.psi.soi_proto.pri_tcp.tcpsi_state) else {
                return nil
            }

            let internet = info.psi.soi_proto.pri_tcp.tcpsi_ini
            let localPort = UInt16(bigEndian: UInt16(truncatingIfNeeded: internet.insi_lport))
            let remotePort = UInt16(bigEndian: UInt16(truncatingIfNeeded: internet.insi_fport))

            return NativeTCPSocket(
                pid: process.pid,
                processName: process.name,
                localAddress: address(from: internet, local: true),
                localPort: localPort,
                remoteAddress: address(from: internet, local: false),
                remotePort: remotePort,
                state: state
            )
        }
    }

    private static func address(from info: in_sockinfo, local: Bool) -> String {
        if info.insi_vflag & UInt8(INI_IPV4) != 0 {
            var address = local ? info.insi_laddr.ina_46.i46a_addr4 : info.insi_faddr.ina_46.i46a_addr4
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count)) != nil else {
                return "0.0.0.0"
            }
            return String(cString: buffer)
        }

        var address = local ? info.insi_laddr.ina_6 : info.insi_faddr.ina_6
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &address, &buffer, socklen_t(buffer.count)) != nil else {
            return "::"
        }
        return String(cString: buffer)
    }

    private static func cString<T>(from value: T) -> String {
        withUnsafeBytes(of: value) { bytes in
            let characters = bytes.prefix { $0 != 0 }
            return String(decoding: characters, as: UTF8.self)
        }
    }
}
