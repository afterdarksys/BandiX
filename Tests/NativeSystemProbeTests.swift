import XCTest
import Darwin
@testable import BandiX

final class NativeSystemProbeTests: XCTestCase {
    func testCurrentProcessCanBeReadWithoutSpawningACommand() throws {
        let currentPID = getpid()
        let process = try XCTUnwrap(NativeSystemProbe.process(currentPID))

        XCTAssertEqual(process.pid, currentPID)
        XCTAssertFalse(process.name.isEmpty)
        XCTAssertGreaterThan(process.threadCount, 0)
        XCTAssertGreaterThan(process.residentBytes, 0)
        XCTAssertNotNil(process.executablePath)
    }

    func testSystemSnapshotContainsCurrentProcess() {
        let snapshot = NativeSystemProbe.snapshot()

        XCTAssertTrue(snapshot.processes.contains { $0.pid == getpid() })
        XCTAssertTrue(snapshot.tcpSockets.allSatisfy { $0.pid > 0 })
        XCTAssertTrue(snapshot.tcpSockets.allSatisfy {
            !$0.processName.isEmpty && !$0.localAddress.isEmpty && !$0.remoteAddress.isEmpty
        })
    }

    func testOpenFileEnumerationIsBounded() {
        let paths = NativeSystemProbe.openFilePaths(pid: getpid(), limit: 2)

        XCTAssertLessThanOrEqual(paths.count, 2)
        XCTAssertTrue(paths.allSatisfy { $0.hasPrefix("/") })
    }

    func testListeningSocketIsAttributedToOwningProcess() throws {
        let descriptor = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(descriptor, 0)
        defer { Darwin.close(descriptor) }

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = 0
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindResult = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bindResult, 0)
        XCTAssertEqual(Darwin.listen(descriptor, 1), 0)

        var boundAddress = sockaddr_in()
        var boundLength = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameResult = withUnsafeMutablePointer(to: &boundAddress) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(descriptor, $0, &boundLength)
            }
        }
        XCTAssertEqual(nameResult, 0)
        let port = UInt16(bigEndian: boundAddress.sin_port)

        let socket = try XCTUnwrap(
            NativeSystemProbe.tcpSockets(pid: getpid()).first {
                $0.state == .listen && $0.localPort == port
            }
        )
        XCTAssertEqual(socket.pid, getpid())
        XCTAssertEqual(socket.localAddress, "127.0.0.1")
        XCTAssertEqual(socket.remotePort, 0)
    }
}
