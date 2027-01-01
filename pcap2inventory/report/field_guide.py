"""Columns and Field Guide text for the Excel workbook, in English and Arabic.

The working sheets are in English only. The Field Guide sheet explains them, and the
workbook is written twice: inventory_EN.xlsx (English guide) and inventory_AR.xlsx (Arabic guide).
"""

from __future__ import annotations

# Header colours by priority, the same as the OT Asset Inventory in ot-asset-register-kit.
NAVY = "1F3864"
PRIORITY_COLOUR = {"High": "C00000", "Medium": "BF8F00", "Low": "548235", "Taxonomy": NAVY, "Auto": "595959"}

# Purdue level labels used by the OT Asset Inventory, so values can be copied across.
LEVEL_LABELS = {0: "L0 - Process / Field", 1: "L1 - Basic Control", 2: "L2 - Supervisory",
                3: "L3 - Site Operations", 4: "L4 - Enterprise", 5: "L5 - Internet / Cloud"}

# (data key or None for a column filled in on site, header, width, priority, example,
#  English help, Arabic help)
ASSET_COLUMNS = [
    ("id", "Asset ID", 10, "Auto", "A003",
     "The number pcap2inventory gives each device in this capture (A001, A002...). It can change when the capture "
     "changes, so give each device your own permanent ID when you copy it into your asset register.",
     "رقم يعطيه pcap2inventory لكل جهاز في هذا الالتقاط (A001 و A002...). ممكن يتغير إذا تغير الالتقاط، "
     "فاعط كل جهاز رقمك الثابت لما تنقله لسجل الأصول."),
    ("name", "Hostname", 18, "Auto", "plc-intake",
     "The device's name when the traffic shows one (PROFINET, LLDP, DHCP, DNS, EtherNet/IP or Modbus). Empty when no "
     "name was seen.",
     "اسم الجهاز إذا ظهر في حركة الشبكة (PROFINET أو LLDP أو DHCP أو DNS أو EtherNet/IP أو Modbus). "
     "يبقى فاضي إذا ما ظهر اسم."),
    ("ip", "IP Address", 14, "Auto", "192.168.10.10",
     "The device's IP address. Empty for a device seen only at layer 2, for example PROFINET DCP or GOOSE.",
     "عنوان IP للجهاز. يبقى فاضي للجهاز اللي ظهر بس في الطبقة الثانية، مثل PROFINET DCP أو GOOSE."),
    ("mac", "MAC Address", 18, "Auto", "00:1b:1b:10:00:10",
     "The hardware address. Traffic that crossed a router carries the router's MAC, so a MAC is kept only when the "
     "device is on the same subnet as the capture point.",
     "العنوان الفيزيائي. الحركة اللي تعدي راوتر تحمل MAC الراوتر، فالأداة تحفظ الـ MAC بس إذا كان الجهاز "
     "في نفس الشبكة الفرعية اللي انسحب منها الالتقاط."),
    ("mac_vendor", "Manufacturer (MAC Vendor)", 24, "Auto", "Siemens AG",
     "The company registered for the first half of the MAC address (IEEE OUI). It is often the maker of the network "
     "card, not of the device, so check it on site.",
     "الشركة المسجلة لأول نص من عنوان الـ MAC عند IEEE (OUI). كثير مرات تكون شركة كرت الشبكة مو الجهاز نفسه، "
     "فتأكد منها في الموقع."),
    ("device_identity", "Device Identity", 30, "Auto", "S7-1200; firmware V4.5",
     "What the device said about itself in the traffic: product name, firmware, serial number, DNS name or protocol "
     "address. The best evidence for Model and Firmware.",
     "اللي قاله الجهاز عن نفسه في حركة الشبكة: اسم المنتج والـ Firmware والرقم التسلسلي واسم DNS أو عنوان "
     "البروتوكول. أفضل دليل لتعبئة Model و Firmware."),
    ("vlans", "VLAN", 8, "Auto", "10",
     "VLAN tags seen on the device's traffic. Empty when the capture port removes the tags.",
     "أرقام الـ VLAN اللي ظهرت على حركة الجهاز. تبقى فاضية إذا منفذ الالتقاط يشيل الـ tags."),
    ("suggested_role", "Suggested Role", 36, "Auto", "Controller (PLC / RTU / IED)",
     "What the device seems to do, worked out from the protocols it answers and the ones it uses. A suggestion: write "
     "the checked role in Confirmed Role.",
     "وظيفة الجهاز المتوقعة، من البروتوكولات اللي يرد عليها واللي يستخدمها. هذا اقتراح، واكتب الوظيفة بعد "
     "التأكد في Confirmed Role."),
    ("confidence", "Confidence", 11, "Auto", "High",
     "How sure the suggestion is: High, Medium or Low. Check the Low ones first.",
     "مدى الثقة في الاقتراح: High أو Medium أو Low. ابدأ التحقق بالـ Low."),
    ("evidence", "Why This Role", 44, "Auto", "Serves Modbus/TCP to 2 clients",
     "The traffic behind the suggested role, in plain words.",
     "حركة الشبكة اللي بني عليها اقتراح الوظيفة، بكلام بسيط."),
    ("level", "Purdue Level", 18, "Taxonomy", "L1 - Basic Control",
     "The Purdue level that fits the suggested role, in the same words as the OT Asset Inventory. Empty for routers, "
     "network devices and unknown devices.",
     "مستوى Purdue اللي يناسب الوظيفة المقترحة، بنفس الكتابة المستخدمة في OT Asset Inventory. يبقى فاضي "
     "للراوترات وأجهزة الشبكة والأجهزة غير المعروفة."),
    ("suggested_zone", "Suggested Zone", 22, "Taxonomy", "Z1 Basic control",
     "The draft IEC 62443 zone the device was put in. The Zones sheet lists every zone.",
     "المنطقة المقترحة حسب IEC 62443 اللي انحط فيها الجهاز. ورقة Zones فيها كل المناطق."),
    ("protocols_served", "Protocols Served", 30, "Auto", "Modbus/TCP (tcp/502)",
     "The services the device answered on, with ports. Only services that replied are counted.",
     "الخدمات اللي رد عليها الجهاز مع المنافذ. تنحسب بس الخدمات اللي ردت."),
    ("protocols_used", "Protocols Used", 26, "Auto", "Modbus/TCP, S7comm",
     "The protocols the device used as a client to talk to other devices.",
     "البروتوكولات اللي استخدمها الجهاز كعميل عشان يتواصل مع أجهزة ثانية."),
    ("talks_to", "Peers", 7, "Auto", "3",
     "How many other devices it talked to.",
     "عدد الأجهزة الثانية اللي تواصل معها."),
    ("first_seen", "First Seen", 20, "Auto", "2026-01-15 08:00:01 UTC",
     "The time of the device's first packet in the capture (UTC).",
     "وقت أول حزمة للجهاز في الالتقاط (UTC)."),
    ("last_seen", "Last Seen", 20, "Auto", "2026-01-15 08:09:59 UTC",
     "The time of the device's last packet in the capture (UTC).",
     "وقت آخر حزمة للجهاز في الالتقاط (UTC)."),
    ("packets", "Packets", 9, "Auto", "482",
     "Packets the device sent and received.",
     "عدد الحزم اللي أرسلها الجهاز واستقبلها."),
    ("notes", "Analysis Notes", 28, "Auto", "Randomised MAC address",
     "Warnings from the analysis, for example a hobby board or a randomised MAC address that lowers the confidence.",
     "ملاحظات من التحليل، مثل لوحة هواة أو عنوان MAC عشوائي يقلل الثقة."),
    (None, "Confirmed Role", 22, "High", "Controller (PLC)",
     "The role after you check the device on site or with its owner. Copy the suggested role if it is right.",
     "وظيفة الجهاز بعد ما تتأكد منها في الموقع أو من المسؤول عنه. انسخ الوظيفة المقترحة إذا كانت صحيحة."),
    (None, "Model", 22, "High", "S7-1500 CPU 1516-3 PN/DP",
     "The exact model, from the label or the engineering project. You need it to match vulnerabilities (CVEs).",
     "الموديل بالضبط، من الملصق أو من مشروع الهندسة. تحتاجه لمطابقة الثغرات (CVE)."),
    (None, "Firmware / SW Version", 16, "Medium", "V2.9.4",
     "The firmware or software version, checked on the device or in the engineering tool. Device Identity may show it "
     "already.",
     "إصدار الـ Firmware أو البرنامج، بعد التأكد منه في الجهاز أو في أداة الهندسة. ممكن يكون ظاهر في "
     "Device Identity."),
    (None, "Criticality", 11, "High", "High",
     "How much the process depends on the device: High, Medium or Low. High devices come first in every fix.",
     "مدى اعتماد العملية على الجهاز: High أو Medium أو Low. الأجهزة High لها الأولوية في أي إصلاح."),
    (None, "Physical Location", 26, "High", "Pump house, cabinet CP-02",
     "Site, building, room and cabinet, so someone can find the device.",
     "الموقع والمبنى والغرفة والكبينة، عشان أي أحد يقدر يوصل للجهاز."),
    (None, "Owner / Department", 18, "Medium", "Operations - Water treatment",
     "Who answers for the device and approves changes to it.",
     "الشخص أو القسم المسؤول عن الجهاز واللي يوافق على أي تغيير فيه."),
    (None, "Notes", 28, "Low", "Checked with the shift lead",
     "Anything else from the site check.",
     "أي شيء ثاني من التحقق في الموقع."),
]

# (data key or None, header, width, priority, example, English help, Arabic help)
ZONE_COLUMNS = [
    ("id", "Zone ID", 8, "Auto", "Z1",
     "The number of the suggested zone.", "رقم المنطقة المقترحة."),
    ("name", "Zone name", 22, "Auto", "Basic control",
     "The suggested zone's name, from the roles of its devices.", "اسم المنطقة المقترحة، من وظائف أجهزتها."),
    ("level", "Purdue level", 18, "Taxonomy", "L1 - Basic Control",
     "The Purdue level of the zone's devices.", "مستوى Purdue لأجهزة المنطقة."),
    ("purpose", "Purpose", 44, "Auto", "Controllers and field devices",
     "What the zone is for.", "الغرض من المنطقة."),
    ("subnets", "Subnets", 18, "Auto", "192.168.10.0/24",
     "The subnets its devices are in.", "الشبكات الفرعية اللي فيها أجهزة المنطقة."),
    ("asset_count", "Assets", 8, "Auto", "7",
     "How many devices are in the zone.", "عدد الأجهزة في المنطقة."),
    ("assets", "Members", 50, "Auto", "A003 plc-intake, A004 plc-filter",
     "The devices in the zone, by Asset ID and name.", "أجهزة المنطقة برقم الأصل والاسم."),
    (None, "Target SL", 11, "Low", "SL 2",
     "The target security level (SL-T) you set for the zone in your IEC 62443-3-2 risk assessment.",
     "مستوى الأمن المستهدف (SL-T) اللي تحدده للمنطقة في تقييم المخاطر حسب IEC 62443-3-2."),
    (None, "Owner", 18, "Medium", "Operations",
     "Who answers for the zone.", "المسؤول عن المنطقة."),
    (None, "Notes", 26, "Low", "Merge with Z2",
     "Your decisions about the zone, for example to merge or split it.",
     "قراراتك عن المنطقة، مثل دمجها أو تقسيمها."),
]

CONDUIT_COLUMNS = [
    ("id", "Conduit ID", 10, "Auto", "C1",
     "The number of the path seen between two zones.", "رقم المسار اللي ظهر بين منطقتين."),
    ("zone_a", "Zone A", 22, "Auto", "Z1 Basic control",
     "One end of the path.", "طرف المسار الأول."),
    ("zone_b", "Zone B", 22, "Auto", "Z3 Supervisory control",
     "The other end of the path.", "طرف المسار الثاني."),
    ("direction", "Who starts", 14, "Auto", "Z3 -> Z1",
     "Which zone opens the connections.", "المنطقة اللي تبدأ الاتصال."),
    ("protocols", "Protocols / ports seen", 30, "Auto", "Modbus/TCP tcp/502",
     "The protocols and ports that crossed the path.", "البروتوكولات والمنافذ اللي عدت في المسار."),
    ("operations", "Operations", 22, "Auto", "read 17, write 1",
     "Reads, writes and program or mode changes seen.", "عمليات القراءة والكتابة وتغيير البرنامج أو الوضع اللي ظهرت."),
    ("cleartext_admin", "Clear-text admin", 16, "Auto", "Telnet",
     "Management protocols without encryption, such as Telnet, FTP or HTTP.",
     "بروتوكولات إدارة بدون تشفير، مثل Telnet أو FTP أو HTTP."),
    ("remote_access", "Remote access", 14, "Auto", "RDP",
     "Remote access protocols, such as RDP or VNC.", "بروتوكولات الوصول عن بعد، مثل RDP أو VNC."),
    ("conversations", "Conversations", 12, "Auto", "2",
     "How many client-server conversations used the path.", "عدد المحادثات بين العميل والخادم اللي استخدمت المسار."),
    ("endpoints", "Endpoints", 50, "Auto", "A008 hmi-01 -> A004 plc-filter",
     "Which device talked to which, client first.", "مين تواصل مع مين، العميل أول."),
    (None, "Allowed?", 11, "High", "Restrict",
     "Your decision for the path: Yes, No or Restrict (allow only some protocols or devices).",
     "قرارك للمسار: Yes أو No أو Restrict (تسمح ببعض البروتوكولات أو الأجهزة بس)."),
    (None, "Firewall rule / notes", 30, "Low", "Allow tcp/502 from A008 only",
     "The rule to write at the zone boundary, or why the path is allowed.",
     "القاعدة اللي تنكتب على حدود المنطقة، أو سبب السماح بالمسار."),
]

FINDING_COLUMNS = [
    ("id", "ID", 6, "Auto", "F1", "The number of the finding.", "رقم الملاحظة."),
    ("severity", "Severity", 10, "Auto", "High",
     "How urgent it is: High, Medium, Low or Info.", "مدى الأهمية: High أو Medium أو Low أو Info."),
    ("title", "Finding", 34, "Auto", "Engineering workstation outside the control zones",
     "A short name for the finding.", "اسم قصير للملاحظة."),
    ("summary", "What was seen", 44, "Auto", "A laptop writes to a PLC",
     "What the traffic showed.", "اللي ظهر في حركة الشبكة."),
    ("why", "Why it matters", 44, "Auto", "Anyone on that network can change the process",
     "The risk, in plain words.", "الخطر بكلام بسيط."),
    ("recommendation", "What to do", 44, "Auto", "Move it into the control zone",
     "The suggested fix.", "الإصلاح المقترح."),
    ("iec62443", "IEC 62443-3-3", 30, "Taxonomy", "SR 5.1 Network segmentation",
     "The IEC 62443-3-3 system requirements it relates to.", "متطلبات النظام في IEC 62443-3-3 المرتبطة بها."),
    ("otcc", "NCA OTCC controls", 36, "Taxonomy", "2-4-1-1",
     "Related NCA OTCC-1:2022 controls (unofficial short titles).",
     "ضوابط OTCC-1:2022 من الهيئة الوطنية للأمن السيبراني المرتبطة بها (عناوين مختصرة غير رسمية)."),
    ("attack_ics", "MITRE ATT&CK for ICS", 30, "Taxonomy", "T0843 Program Download",
     "Related MITRE ATT&CK for ICS techniques.", "أساليب MITRE ATT&CK for ICS المرتبطة بها."),
    ("evidence", "Evidence", 50, "Auto", "A010 -> A003: S7comm download",
     "The conversations behind the finding.", "المحادثات اللي بنيت عليها الملاحظة."),
    (None, "Status", 12, "Low", "Open",
     "Where the fix stands: Open, In progress, Fixed or Accepted.",
     "حالة الإصلاح: Open أو In progress أو Fixed أو Accepted."),
    (None, "Owner", 16, "Medium", "OT engineering",
     "Who fixes it.", "المسؤول عن الإصلاح."),
]

CHANGE_COLUMNS = [
    ("change", "Change", 18, "Auto", "New device",
     "What changed since the baseline: New device, New connection, Role or MAC change, Not seen any more.",
     "نوع التغيير من آخر مقارنة: جهاز جديد أو اتصال جديد أو تغير في الوظيفة أو الـ MAC أو جهاز ما عاد ظهر."),
    ("item", "Device or connection", 36, "Auto", "192.168.10.77",
     "The device or connection that changed.", "الجهاز أو الاتصال اللي تغير."),
    ("before", "Before", 26, "Auto", "IT host",
     "What the baseline showed.", "اللي كان ظاهر في المقارنة السابقة."),
    ("now", "Now", 32, "Auto", "HMI / SCADA server (low)",
     "What this capture shows.", "اللي يظهر في هذا الالتقاط."),
    ("why_it_matters", "Why it matters", 50, "Auto", "Check that this device is approved",
     "What to check.", "وش لازم تتأكد منه."),
    (None, "Explained?", 11, "High", "Yes",
     "Yes when you know the reason for the change, No when it needs a closer look.",
     "Yes إذا عرفت سبب التغيير، و No إذا يحتاج تحقيق أكثر."),
    (None, "Notes", 30, "Low", "New HMI, change request CR-118",
     "The reason, or who is looking into it.", "السبب، أو مين يتابعه."),
]

CONVERSATION_COLUMNS = [
    ("client", "Client", 26, "Auto", "A008 hmi-01", "The device that opened the conversation.", "الجهاز اللي بدأ المحادثة."),
    ("server", "Server", 26, "Auto", "A004 plc-filter", "The device that answered.", "الجهاز اللي رد."),
    ("protocol", "Protocol", 14, "Auto", "Modbus/TCP", "The protocol, by port or by payload.", "البروتوكول، من المنفذ أو من المحتوى."),
    ("transport", "Transport", 9, "Auto", "tcp", "TCP, UDP or a layer 2 protocol.", "TCP أو UDP أو بروتوكول من الطبقة الثانية."),
    ("port", "Port", 7, "Auto", "502", "The server port.", "منفذ الخادم."),
    ("packets", "Packets", 9, "Auto", "482", "Packets in both directions.", "عدد الحزم في الاتجاهين."),
    ("bytes", "Bytes", 10, "Auto", "33787", "Bytes in both directions.", "عدد البايتات في الاتجاهين."),
    ("operations", "Operations", 22, "Auto", "read 119, write 119", "Reads, writes and other operations.", "القراءة والكتابة والعمليات الثانية."),
    ("details", "Details", 44, "Auto", "FC3 Read Holding Registers x119", "The function codes or services seen.", "أكواد الوظائف أو الخدمات اللي ظهرت."),
    ("recognised_by", "Recognised by", 12, "Auto", "payload",
     "payload = the tool read the protocol itself; port = only the port number matched.",
     "payload تعني الأداة قرت البروتوكول نفسه، و port تعني إن رقم المنفذ بس هو اللي تطابق."),
    ("first_seen", "First seen", 20, "Auto", "2026-01-15 08:00:02 UTC", "The first packet (UTC).", "أول حزمة (UTC)."),
    ("last_seen", "Last seen", 20, "Auto", "2026-01-15 08:09:59 UTC", "The last packet (UTC).", "آخر حزمة (UTC)."),
]

SHEETS = [
    ("Asset Inventory", "Fill in",
     "Every device seen in the capture, one row each. The grey columns come from the traffic; fill the coloured "
     "columns on the right after you check each device on site.",
     "كل جهاز ظهر في الالتقاط، كل جهاز في صف. الأعمدة الرمادية من حركة الشبكة، والأعمدة الملونة على اليمين "
     "تعبيها بعد ما تتحقق من كل جهاز في الموقع."),
    ("Zones", "Fill in",
     "Suggested IEC 62443 zones. Set the target security level in your risk assessment.",
     "المناطق المقترحة حسب IEC 62443. حدد مستوى الأمن المستهدف في تقييم المخاطر."),
    ("Conduits", "Fill in",
     "Every path seen between two zones, with its protocols. Decide which ones to allow and write the firewall rules.",
     "كل مسار ظهر بين منطقتين مع بروتوكولاته. قرر وش تسمح فيه واكتب قواعد الجدار الناري."),
    ("Findings", "Fill in",
     "Things worth checking, each tied to IEC 62443-3-3, NCA OTCC and MITRE ATT&CK for ICS. Track each one in Status "
     "and Owner.",
     "أشياء تستاهل التحقق، وكل وحدة مربوطة بـ IEC 62443-3-3 و OTCC و MITRE ATT&CK for ICS. تابع كل وحدة في "
     "Status و Owner."),
    ("Changes", "Fill in",
     "Only when you compare with an earlier report (--baseline): new devices, new connections and devices not seen any "
     "more.",
     "تطلع بس إذا قارنت مع تقرير سابق (\u200e--baseline\u200e): أجهزة جديدة واتصالات جديدة وأجهزة ما عادت تظهر."),
    ("Summary", "Auto",
     "The capture and the counts. Protected without a password so the numbers are not typed over.",
     "معلومات الالتقاط والأعداد. محمية بدون كلمة سر عشان ما أحد يكتب فوق الأرقام بالغلط."),
    ("Conversations", "Auto",
     "Every client-server conversation, for detailed review. Protected without a password.",
     "كل محادثة بين عميل وخادم، للمراجعة التفصيلية. محمية بدون كلمة سر."),
    ("Field Guide", "",
     "This sheet: what each column means, tips and the glossary.",
     "هذي الورقة: معنى كل عمود ونصائح وقاموس المصطلحات."),
]

GUIDE = {
    "en": {
        "column_header": "Why it matters / what to write",
        "tips": [
            "How to use this workbook:",
            "1) Nothing was sent to the network: every value comes from reading the capture file. Roles, Purdue levels "
            "and zones are suggestions until someone who knows the site confirms them.",
            "2) Grey headers are filled by pcap2inventory. Coloured headers are for you, by priority: red = High, "
            "amber = Medium, green = Low, navy = reference (Purdue level, zone, standards). Blank red cells turn pink.",
            "3) Start with the devices that have Low confidence and with the High findings, then check the rest.",
            "4) To move the devices into the OT Asset Inventory of ot-asset-register-kit, open assets.csv (same folder) "
            "in the kit's viewer page, or copy Asset ID, Hostname, IP Address, MAC Address, Manufacturer, VLAN and "
            "Purdue Level across.",
            "5) A longer capture (a full shift or a week, with start-up and maintenance) finds more devices and "
            "connections. See docs/capture-guide.md in the repository.",
        ],
        "sheets_title": "Sheets in this workbook",
        "sheets_head": ("Sheet", "Type", "What it holds", ""),
        "zones_title": "Zones sheet",
        "conduits_title": "Conduits sheet",
        "findings_title": "Findings sheet",
        "changes_title": "Changes sheet (only with --baseline)",
        "conversations_title": "Conversations sheet",
        "glossary_title": "Glossary",
        "glossary_head": ("Term", "", "Meaning", ""),
        "note": "Roles, zones and conduits are suggestions from passive traffic analysis. Confirm them with people who "
                "know the site before you use them in a design or an assessment. OTCC links are unofficial short titles.",
    },
    "ar": {
        "column_header": "ليش هذا الحقل مهم / وش تكتب فيه",
        "tips": [
            "طريقة استخدام الملف:",
            "1) ما انرسل شيء للشبكة: كل قيمة جت من قراءة ملف الالتقاط. الوظائف ومستويات Purdue والمناطق "
            "اقتراحات لين يأكدها أحد يعرف الموقع.",
            "2) العناوين الرمادية يعبيها pcap2inventory. العناوين الملونة لك حسب الأولوية: الأحمر High، والذهبي "
            "Medium، والأخضر Low، والكحلي مرجع (مستوى Purdue والمنطقة والمعايير). الخانة الحمراء الفاضية تصير وردية.",
            "3) ابدأ بالأجهزة اللي ثقتها Low وبالملاحظات High، بعدها كمل الباقي.",
            "4) عشان تنقل الأجهزة لملف OT Asset Inventory في ot-asset-register-kit، افتح assets.csv (في نفس المجلد) "
            "في صفحة العرض حقت العدة، أو انسخ Asset ID و Hostname و IP Address و MAC Address و Manufacturer و VLAN "
            "و Purdue Level.",
            "5) الالتقاط الأطول (وردية كاملة أو أسبوع، مع التشغيل والصيانة) يطلع أجهزة واتصالات أكثر. شوف "
            "docs/capture-guide.md في المستودع.",
        ],
        "sheets_title": "أوراق الملف",
        "sheets_head": ("Sheet", "Type", "وش فيها", ""),
        "zones_title": "ورقة Zones (المناطق)",
        "conduits_title": "ورقة Conduits (المسارات بين المناطق)",
        "findings_title": "ورقة Findings (الملاحظات)",
        "changes_title": "ورقة Changes (التغييرات، بس مع \u200e--baseline\u200e)",
        "conversations_title": "ورقة Conversations (المحادثات)",
        "glossary_title": "قاموس المصطلحات",
        "glossary_head": ("Term", "", "المعنى", ""),
        "note": "الوظائف والمناطق والمسارات اقتراحات من تحليل سلبي لحركة الشبكة. أكدها مع ناس يعرفون الموقع قبل "
                "ما تستخدمها في تصميم أو تقييم. روابط OTCC عناوين مختصرة غير رسمية.",
    },
}
