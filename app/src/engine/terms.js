// Words of computing and administration. The larger part was counted in the identifiers of
// public software (the library of Python, packages, the commands of PowerShell). General
// terms for operations, trade and Dutch administration were added by hand. A name for a
// rule, a job, a metric or a table is built from such words, a name for a machine or an
// account rarely is.
const Terms=(()=>{
 const set=s=>new Set(s.trim().split(/\s+/));
 const strong=set(`abandon abort above ahead behind through absolute abstract accelerate accelerator acknowledge acquire acquired activate activation actual adapter adapters adaptive addition additional address adjacent adjust adjusted adopt advanced aggregate
  aggregation alias align aligned alignment alive allocated allocation allocator almost along alphabet already also alternative alternatives always amount analysis analyze annotated annotation anomaly anonymous answer
  answering applied apply approx approximate arbitrary archiver arithmetic around array arrears ascii asin aspect assemble assertion assets assign assigned assignment assignments assistance assistant assume assumptions
  atleast attach attention audio auditing author authority auxiliary avail available average await axis back backfill background backlog backoff backpressure backward backwards balancer bandwidth based basename bases basic
  basis beginning behavior below best bias billing binding binds bins bits black blacklist blank blend blocking blocklist blocks bluetooth booking bool boolean boost boot border both bound boundary bounds bracket break
  breaker breaks broadband broadcast broker budget buff built bulk bulkhead business cached caching calculate calculus calendar calibration call callback called calls cancel cancellation cancelled capacity caps captured
  carrier cases casting catch catchup cause chained changed changelog channels chap char characters checked checkin checking checkout checkpoint choice choices choose chop chunk chunked chunks cipher claim classes cleaned
  cleanse clearing click clone closer closest closing cluster clustering collapse collation collect collected collection collections colon columns comb combinations combine combined comm comma common communicate comp
  compactor comparable compare comparison compatibility compatible compilation compile compiled compiler complement complete completed completion complex compliance compose composite compound compressed compression
  computed concurrency conditional conf configure configured confirm confirmation conflict conformance congestion consignment consistency const constant constraint constraints construct construction consume consumed
  consumer contain contained contains contention continue continuous controller convergence conversion converted converter cookies coordinates copied copyright core correct correction correlation corrupt corrupted cost
  could courier coverage crawler creation creator credit cronjob ctrl cumulative current custom customs cutoff cutover cycle cycles datafeed deadline deadlock debounce debtor decay decimal decision declaration declare
  declared decode decommission decorator decrypt decryption dedicated dedup deduplicate deduplication deferred define defined definite definition definitions defrag degraded degree degrees delegate delegation delist
  delivery demo dense denylist dependent depends deprecated deprovision dequeue derived descending describe deserialize desired destroy detach detect determine developer diagnosis diagnostic diagnostics dictionary
  difference different digit digits dimension dimensions dimm directed directive disable discard discover discrete dispatch dispatcher dispatching display disposition dist distance distribute distributed distribution
  distributions divide dividend division docs dont double downgrade downlink drift dropped dummy dunning duplex duplicate dynamic each edit effect effective eject elasticity element elementary elements eliminate else
  embedded empty enable enclosure encryption ended ending endpoint ends enforcement enhanced enqueue enrich enrichment enrollment ensure enter entered entities equality equals equivalent erase escalation escape escaped
  escapes estimate eval evaluate evaluated every eviction exact example examples except excess exclude excluded exclusion exclusive execution exemption exhaust exhausted exhaustion exist existing exists expand expanded
  expansion expect expected experimental expiration expires expiry explain explicit exporter expose extend extended extract extracted extraction extrapolate extras factories failback failing failover failures fallback
  false fanout fault federation fetcher fetching fill filled final finalize finally find finish finished finite first fixed flapping flip floating flusher folded forbid forbidden forced fore forecast forever forget
  formatter formatting formula forwarding forwards found fraction fragment fragments framing freight frontend fulfillment fulfilment fully functional funnel fuzzy garbage gather gathered general generate generated
  generator generators generic geofence geometry given goodput gossip gram graphics greater guess guides gzip handoff handover hardening hashing heading healing healthcheck heartbeat held higher highest highlight hint
  hints histogram history hits horizontal hotspot housekeeping href hydration idempotent identical identification identify ignore ignored illegal images imaginary immediate impersonation implementation implemented implied
  imported importer impossible inactivity incl include included includes incoming incomplete increase increasing independent indexed indexes indices infinite infinity information informational infrastructure ingest
  ingester ingestion ingress inherit inherited initial initiate inject inline inner insensitive insert inserted inspect installer instances instruction instructions instrumentation intake integer integral integrate
  integration integrity intel inter interact interlock intermediate international interpreter interrupt interrupted intersect intersection inventory invoicing irrigation isolated issue italic items janitor jitter join
  joined journal journaling justify keep keepalive kept kern keyboard keyword keywords kill known lambda larger last later latest latex learning ledger lenient less licensing lifecycle lifetime limited linear linked linter
  listen literal liveness loaded loading loads localization locals locate lockout logging logical logistics longest look looks lookup losses lowered machinery macro mailer mailing maintenance make managed manifest manual
  many maps masked matched matches matching math maybe mean measure measurement median member members membership memo metering meth middleware migrator minimal minimum minus misc miscellaneous misconfiguration mismatch
  missed missing mixed mobile mock modeling moderation modified modify mods modular mono moved multi multicast multiple multiply mutation mutex mutually names nearest need needed needs negative negatives neighbor
  networking never newer next norm normal normalization notebook nothing notifier numbered numeric numerical objects obsolete occupancy offboarding onboarding once ones onsite operational operators optimal optimization
  optimize optional orchestrator ordered ordering original orphan orphaned others outage outgoing overcommit overdue overflow overhead overlapping overload override overrun oversize owned packaging packing pager paging
  pairs paragraph parents parser partitioning passes passwordless pause paymaster payroll peer penalty pending percentage percentile perception performance periodic permanent permanently permissions persistence persistent
  phrase physical picking pinning pipeline pipelines planner plugin plural polling popup positive possibilities possible posting postponed potential precision predecessor predict predicted prediction predictions prefer
  preference preferred prefetch preflight preload prep prepare prepared prerequisite presence present preserve pretty prev previous primitive printable printers printing prior prioritization probability probing problem
  proc processed processor processors procurement produce projection promote prop proper proposal props protected protection protector provided provides provisioning proximity proxying pruning pseudonym publisher purchase
  purchases purging qualified quarantine question queueing quit quorum quotas quote quoted quotes rand random rational reached readiness reading readonly real reassign rebalance rebalancing rebase rebuild receive received
  receiver recent recipe reclaim reclamation recommended reconcile reconciler reconciliation reconstruct recovery recurring redeploy redirect redirection redis redo reduce reduced reduction redundant referenced refine
  registered registration regular reindex relation relations relative relevant remainder remaining remediation remittance remove render rendered renewal reorder reorg repack repair repay repeat repeated repeats replace
  replaced replacement replacements replay replica replicas replicate replicated replication replicator reporter repository represent representation reprocess requeue require required requires rerun resampling reservation
  reserved residual residue resize resolution resolver rest restock restocking resume resync resynchronization retail retain retention retransmit retries retry returns revalidate reversal reverse reversed revocation revoke
  rewind rewrite rollback rollforward rollout rollup roster rota rotation rounding routing runbook rundown runs safe samples sampling sanitizer satisfied saturation save saved scaler scaling scenario scheduler scheduling
  scraper scraping scrub scrubber secondary seconds seeding seek seen segmentation select selected selection selective send sensitive sensors sent sentence sentences separate separated serialization serve sets settlement
  sharding shifted shipment shipments shipping shortest show shuffle shut sidecar signed similar simplified since single singular sized skew skip skipped slash slices sliding smallest smoothing snapshot snapshots sniffing
  solution solve soon sort sorted sorting sources spec specialized specific specified specs spillover splits spooler spooling staging stale standby starting starts starvation stat statements static statistics stats
  stocktake stocktaking stopping stored strategies strategy streaming streams stride strings strip stripped struct structure structured structures stuff submit subs subscription subsequent substitute successor suggest sums
  supplied supported supports suppress suspend sweeper symbolic syncer synchronization syncing syntax tabs tagged tagging tags take takeover takes tamper tariff taxonomy telemetry templating temporal tenancy term terminal
  terminate terminator terms thing third threaded threads throttle throttled throttling throughput timed timeouts timer timesheet timetable timing today together toggle toggles tokenization tolerance traceability traced
  tracing tracked tracker tracking trailing training transcode transcoder transcoding transfers transformation transition translate translation translator triage tries trim trimmer troubleshooting truncate truncated
  truncation tuning turnover typecheck typed typing unassigned unavailable unbounded undelivered underrun undo unexpected unfinished unhealthy uniform uninstall unix unless unlink unlock unmount unpack unpaid unreachable
  unresponsive unsafe unsigned unsubscribe until unused unwrap uplink upper upsert uptime urls usage used uses using utilisation utilities utilization utils vacuum validator valuation valued views visibility visible
  visited void voucher vouchers vulnerability wait waiters waiting want warmup warn watchdog watermark weak webhook webhooks weighted weights whitelist width wipe workflow workflows working workload workloads wrapped
  wrapper wraps writing written wrong yield zeros`);
 const dutch=set(`aanlevering aanmaning aanpassing aanroep aanslag aansluiting aansturing aanvulling abonnement achterstand administratie afboeking afdruk afhandeling afkeur afkeuring aflevering afmelding afronding afschrift afsluiting
  afstemming afwijking agenda antwoordtijd archief archivering artikel artikelen artikelgroep backup balans basis batterij bediening beeld beheerproces belasting beleid bemonstering berekening besteding bestelbon
  bestelling bestelregel betaalbatch betaling betalingen bevoorrading bezetting bezorging blokkering boeking boekingen bondig brandmelding brandstof bron budget capaciteit categorie centrale certificaat clausule compressie
  configuratie controlelijst conversie correctie correcties creditering cyclus dagafsluiting dagrapport datakwaliteit debiteuren declaratie dekking dienstregeling dienstrooster doorlooptijd doorstroom doorvoer drempel
  drempelwaarde drukmeting drukvoeler duplicaten energiemeting export facturatie facturen factuur filtering foutafhandeling foutmelding frequentie gebruik gegevens goedkeuring grens grenswaarde groepsbeleid grootboek
  handmatig heraanmelding herbevoorrading herhaling herindexering herinnering herinneringen herinrichting herstart herstel hersteltest incasso inkoop inkooporder inlezen inrichting inschrijving inspectie instelling intake
  inventaris inventarisatie invoer jaarafsluiting jaaropgave kalibratie kengetal keuring keuze klimaatregeling koeling koppeling koppelingen koppelvlak kosten kwaliteit kwaliteitscontrole laadtijd lastverdeling leegloop
  levering leveringen licentie licenties logboek logistiek looncomponent loonrun loonverwerking looptijd luchtdruk luchtvochtigheid maandafsluiting maandrapport marge meetwaarde meetwaarden meterstand meting metingen
  migratie mutatie mutaties nabewerking nacalculatie nachtrun nachtverwerking nalevering navulling netwerkverkeer noodstop noodstroom normering onderhoud onderhoudsvenster ontdubbeling ontgrendeling ontsleuteling ontvangst
  opbouw opdracht openstaand opruimen opruiming opslag opstart opstarttijd opvolging opvraging orderregel overboeking overdracht overzicht pakbon parameter pauze periodiek personeelsplanning planning prestatie prestaties
  prijslijst prijswijziging procesbewaking proef proefdraaien proefdruk prognose publicatie raming rapportage reactietijd reconciliatie regeling registratie reiniging rekening rekeningen rekenmodel reparatie reservekopie
  reservering reserveringen responstijd retour retouren retourstroom rittenplanning rooster roosters routering ruimtebeheer salaris salarisrun samenvoegen samenvoeging schaling schijfruimte schoonmaak selectie signalering
  sjablonen slijtage snelheid spanning spoed spoelen statistiek status steekproef storing storingen stroomverbruik synchronisatie tarief tarieven tegenboeking telling tellingen temperatuur termijn terugboeking
  terugkoppeling terugzetten tijdregistratie tijdslot toegangsbeleid toekenning toelating toeslag toetsing toewijzing totaal transport uitgifte uitlevering uitlezen uitlezing uitrol uitval uitvoer uitwijk uitwisseling
  urenstaat vacature validatie veiligheid ventilatie verbinding verbruik verbruiksmeting verdeling vergrendeling verificatie verkoop verloop vermogen vernietiging vernieuwing verplaatsing versie versleuteling vertraging
  verval vervaldatum vervanging verversing verwarming verwerking verwerkingstijd verwijdering verzameling verzending verzoek vlotter voeding voorbereiding voorraad voorraadcorrectie voorraadtelling voortgang vracht
  vrachtbrief vrijgave vulgraad waarschuwing wachtrij wachttijd wasprogramma waterdruk waterstand weekafsluiting weekrapport weergave werkbon werkbonnen werkgeheugen werkinstructie werklast werkorder werkorders wijziging
  wijzigingen wisselkoers zekering zending zendingen zoekopdracht`);
 // Technical as well, but these words also name things, places, colours and qualities, so
 // people build names from them. Without a word from the other lists they prove nothing.
 const weak=set(`advance alpha altitude anchor angle apart arabic arrow atom atomic atoms band bare bars beam bell beta blue bold bottom brace branches bright broken builder camel capture card cast catalogue ceiling cell cells center
  character child children chinese circular clamp clear clip clock closure concrete corners crop cross culture dash dead deep delta dots drain draw dual eager early echo edges eggs energy equal experience factory fake
  fancy fast feedback fields finder flash flat flex flexible float floats flush folders follow fork foundation four frame frames free freeze fresh friendly frozen fuse fused fusion future futures gamma good grad graphs
  gray greedy green grey grid ground grow guard guarded guards half hard head heads heap height hello helper hidden hide hold holder home hooks icon item joint jump killer lang laps large latin launch layers lazy lead
  leading leaf least leave leaves left legacy lens libs lift light like lines links lite live locked locker locks long loose loss lower magic major margin mark marked marker markers marks marshal masks matrix maximum meta
  meter micro middle minor mirror modern modes naive nest nested nodes okay omega opener outer outs packed pages pair paper parallel parts pass past patched paths peek perfect pick pickle pickled piece pieces pinned pipe
  pipes place places play plot pointer polar pole poly pools ports powers prime privacy promise pure quad quick quiet ragged raise raises readers reflect regions rich right roaming roll roots round ruler runner scale
  scales scatter second seed self shape shapes shells shield short shot side sigma sign signals silent simple sink sleep slice slope slot slots slow small smart sock socks soft space spaces span spawn special speech square
  squeeze stable stacked star stem steps still store strong styles super swap tables tablet tail targets taylor tell temperature theta three throw tile times tiny torch touch train trained trainer trans trees trial
  triangle triple true truth tune union unique unit units universal vector vertical vision visit visitor visual walk wheel white whole wild witness word words work world wrap yellow zero zeta`);
 const form=(l,w)=>l.has(w)||w.length>4&&w.endsWith('s')&&l.has(w.slice(0,-1));
 return {strong:w=>form(strong,w)||dutch.has(w),weak:w=>form(weak,w)};
})();
