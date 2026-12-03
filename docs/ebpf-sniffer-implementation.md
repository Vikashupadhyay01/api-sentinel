\# API Sentinel – Aya Framework Setup and TCP eBPF Sniffer



\*\*Developer:\*\* Asha Uniyal  

\*\*Assigned Role:\*\* eBPF Network Sniffer (Rust) and Latency Audit  

\*\*GitHub Branch:\*\* m4-sniffer  

\*\*Module:\*\* Kernel-Level Network Monitoring



\---



\## 1. Project Overview



API Sentinel is a runtime API security monitoring system designed to identify suspicious API activity, Broken Object Level Authorization (BOLA) and undocumented Shadow APIs.



The eBPF monitoring component is responsible for observing selected Linux kernel network events and providing structured connection information to the userspace application.



The implementation uses Rust and the Aya eBPF framework.



\## 2. Development Environment



\- Operating System: Kali Linux

\- Virtualization: Oracle VirtualBox

\- Architecture: AMD64

\- Kernel: 7.2.15+kali-amd64

\- Rust: 1.100.0

\- Cargo: 1.100.0

\- Clang: 21.1.8

\- BPFTool: 7.8.0



\## 3. Commit 2 – Aya Framework Setup



\*\*Objective:\*\* Establish the Rust and eBPF development workspace.



\### Framework Components



\*\*Aya Framework:\*\* Provides Rust libraries and tools for developing, loading and managing eBPF programs.



\*\*eBPF Kernel Component:\*\* Executes monitoring logic inside the Linux kernel.



\*\*Rust Userspace Component:\*\* Responsible for loading the eBPF program, attaching monitoring hooks and processing events.



\### Workspace Responsibilities



\- Kernel-side eBPF program development.

\- Userspace loader and event processing.

\- Cargo dependency and workspace configuration.

\- eBPF compilation and build management.



\## 4. Commit 3 – TCP Socket Monitoring



\*\*Objective:\*\* Develop a TCP monitoring component using the Linux socket state tracepoint.



\### Tracepoint



`sock:inet\_sock\_set\_state`



This tracepoint provides information about TCP socket state transitions.



\### Information to Monitor



\- Old TCP connection state.

\- New TCP connection state.

\- Source port.

\- Destination port.

\- Source IP address.

\- Destination IP address.

\- Network protocol.

\- Address family.



The actual fields and types are determined by the running kernel's tracepoint format.



\### TCP Connection States



The monitoring component focuses on transitions involving states such as:



\- TCP\_CLOSE

\- TCP\_LISTEN

\- TCP\_SYN\_SENT

\- TCP\_ESTABLISHED

\- TCP\_FIN\_WAIT

\- TCP\_TIME\_WAIT



\## 5. eBPF Event Processing Architecture



The intended event processing flow is:



1\. Linux kernel generates a TCP socket state event.

2\. The eBPF tracepoint program receives the event.

3\. Relevant connection information is extracted.

4\. A structured TCP event is prepared.

5\. Events are submitted through an eBPF Ring Buffer.

6\. The Rust userspace component receives and processes the events.



\## 6. Event Structure



The planned event structure includes:



| Field | Description |

|---|---|

| old\_state | Previous TCP state |

| new\_state | Current TCP state |

| source\_port | Source port |

| destination\_port | Destination port |

| source\_address | Source IP address |

| destination\_address | Destination IP address |

| protocol | Network protocol |

| family | Address family |



The kernel and userspace event structures must have matching memory layouts.



\## 7. Userspace Processing



The Rust userspace application is responsible for:



\- Loading the eBPF object.

\- Attaching the tracepoint.

\- Reading events from the Ring Buffer.

\- Decoding event information.

\- Displaying structured network connection data.

\- Preparing events for subsequent backend integration.



\## 8. Testing and Validation Plan



The monitoring component will be evaluated using:



\- TCP traffic generated through curl.

\- Local HTTP test server connections.

\- TCP connection state transition verification.

\- Event reception and decoding.

\- Ring Buffer event delivery.



\## 9. Latency Audit – Planned Work



The performance evaluation will compare API response times under two conditions:



1\. Monitoring component disabled.

2\. Monitoring component enabled.



Metrics include:



\- Average response time.

\- P50 latency.

\- P95 latency.

\- CPU utilization.

\- Memory utilization.

\- Dropped event count.



The project performance target is less than 5 ms additional API latency. This must be established through benchmarking.



\## 10. Integration Scope



The structured network events are intended to support the API Sentinel Python backend and security dashboard.



The TCP tracepoint provides socket-level information. Application-level HTTP and HTTPS visibility requires a separate integration with an appropriate proxy or application-layer instrumentation.



\## 11. Development Deliverables



\- Aya-based Rust eBPF workspace.

\- TCP socket monitoring component.

\- Structured network event definition.

\- Ring Buffer communication.

\- Rust userspace event processing.

\- TCP monitoring test documentation.

\- Latency benchmarking results.



\## 12. Assigned Responsibility



\*\*Asha Uniyal – eBPF Network Sniffer and Latency Audit\*\*



Responsible for the design and development of the kernel-level network monitoring component, Rust userspace event processing and performance evaluation.

