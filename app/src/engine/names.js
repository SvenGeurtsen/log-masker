// Words that people like to give to machines, accounts and rooms, as RFC 1178 describes:
// animals, plants, stones, food, landscapes, weather, objects. English and Dutch. A log
// hardly uses them for anything else. Words with a meaning in computing are left out.
const NameThemes=(()=>{
 const words=new Set(`aansteker aardbol abacus achtbaan almanac amazonite anorak apatite apron aventurine bakfiets bakje balaclava balkon ballon barometer basilisk beanie bezemkast bifrost binoculars bloempot bluebonnet bobbin boekenkast
  boemerang bonnet bookend boomhut bootje borstel bowtie bril broodplank broodrooster brug buidel bungalow calliope candelabra carafe cardigan carnelian castanet censer cerberus chaise chalcedony charon chessboard chimera
  chrysoprase cinnabar cistern clog coaster colander corkboard cornflower corset crocus crucible cufflink cyclops dakpan decanter deken delphinium deurbel deurmat diorama dobbelsteen dobber doedelzak dolomite doormat
  draaimolen draak dreidel dryad dustpan dwarf dweil earmuff edelweiss eetkamer eierdop emmertje epidote etui eyeglass fietsbel figurine flask flintlock fluitketel fluorite footstool forsythia foxtail frisbee galena
  galoshes gavel gladiolus glijbaan goblet goldenrod golem gordijn gown grammofoon grinder gyroscope hairpin hangmat harpoen hatbox heirloom hellebore hengel hoed hollyhock honeydew hooiberg hooivork hookah houtblok
  howlite huginn hypnos ijspegel inkpot inkwell jojo jonquil jumper kachel kaleidoscope kapstok karaf kazoo keyhole kiepkar kiln kilt kist klapstoel kleed knocker koffer koffiekan koffiemolen kompasroos kookpot koord kraal
  krijtbord kroon kruk kunzite kurk kussen kyanite laars labradorite lampion lampshade lantaarnpaal lappendeken larimar larkspur lazuli lectern legging legpuzzel leunstoel lobelia loep lozenge luifel lunchbox mand mantel
  marimba masker matchbox medaille metronome midgard milkweed minotaurus mjolnir moccasin molensteen morpheus muninn muts muziekdoos naaimachine nachtkastje nasturtium nutcracker nymph ocarina ogre oilcan olielamp oorbel
  overcoat oxalis padlock pantoffel paraplubak parchment parka pavilion pebbles peddel pegboard pendule pennyroyal pepermolen pepperpot percolator periwinkle picnic pijl pipette pitcher pixie placemat plank poncho
  poppenkast porselein postcard potholder potlood pottery proteus puppet quiver ragnarok raincoat ramekin rammelaar ranunculus rattle rekenraam ringband rolstoel rugzak rutile sambabal sandals satyr saucer sawhorse
  scabbard schaakbord schaar schatkist schemerlamp schilderij schoen schort scythe seesaw selenite servet shawl sieve sjaal skelter sleipnir sleutelbos sleutelgat slinger snapdragon sneaker sneeuwpop sneeuwschuiver
  snowglobe sodalite soeplepel sombrero spaarpot speeldoos spijkerbroek spinel springtouw spyglass stapler stoeptegel stoomboot stopwatch strijkijzer strik stuiter suitcase sweater tafelkleed tamboerijn tambourine tankard
  tansy teaspoon tektite theedoek theekan theelepel theemuts thermos tiara tigereye toboggan tondel toolbelt toverstaf trechter tribune trillium trinket trivet trophy trui tulband tureen tuxedo tweezers vaandel valkyrie
  vergiet verrekijker vingerhoed vishaak vlag vlaggenmast vliegtuig vogelhuis vouwfiets vulpen waaier waistcoat wandelstok wardrobe washboard wasknijper watchtower waterkan waterrad waterwheel weathervane wekker wieg
  wielklem wigwam windchime wreath yarrow yggdrasil zaklamp zandloper zeepbel zeepkist zeolite zonnebril zonnewijzer zweefvliegtuig zwemband
  aap aardappel aardbei aardvark abrikoos abyss acacia accordion acorn afterglow agate alabaster albatross alder alligator almond almonds alpaca amaranth amaryllis amethyst anaconda ananas anemone angelfish anise ansjovis
  anteater antelope anvil appel apricot aquamarine archipelago armadillo armchair arroyo artichoke asparagus aspen aster asteroid atoll augurk avalanche avocado axe azalea azurite baai baars backpack badger badlands bagel
  balloon bamboo banaan banana bandana banjo banshee banyan baobab barley barracuda basalt basil bassoon bathtub bayou beach beaver beer beetle begonia beret beryl beuk bever bezem birch biscuit bison blackbird blanket
  blossom bluebell blueberry bluebird bluff boar bobcat boeg boei bog bonfire boomerang boomgaard boomklever  bosbes bosuil boterbloem boterham boulder boxwood braam bracelet bramble branding brandnetel breeze briar
  brioche broccoli bromfiets bromvlieg brook broom brownie buckle buffalo bugle buizerd bulldog bumblebee burgundy burrito butte butter buttercup butterfly buzzard cabbage cabin cactus camel camellia canary candle canoe
  canteen canyon capybara caracal caramel caravan cardamom caribou carnation carousel carriage carrot cashew castle catapult caterpillar catfish cathedral cauldron cauliflower cavern cedar celery cello centaur chalet
  chalice chameleon chandelier chapel chariot cheddar cheese cheetah cherry chestnut chickadee chicken chili chimpanzee chinchilla chipmunk chisel chocolate chopstick chrysanthemum chutney cicada cider cinnamon citrine
  citroen clam clarinet clematis cliff clove clover coast cobalt cobra cobweb cockatoo cocoa coconut comet condor conifer constellation coral coriander corkscrew cormorant cosmos cottage cougar cove coyote crab cradle
  cranberry crater crayon creek crescent cricket crimson crocodile croissant crow crowbar crown crumble cuckoo cucumber cumin curlew currant cushion custard cutlass cyan cyclone cymbal cypress dadel daffodil dageraad
  dagger dahlia daisy dale dandelion dauw daybreak deer desert dewdrop diamond dijk dinghy dingo distel dogwood dolfijn dolphin donkey doorbell dormouse dove dragon dragonfly drawbridge driehoek drizzle duck duif duin
  dulcimer dumpling dune dusk eagle easel ebony echidna ecru eekhoorn eel eend egel eggplant egret eik eikel eiland ekster eland elderberry elephant elk elm emerald emmer emu equinox ermine erwt esdoorn espresso estuary
  eucalyptus ezel fakkel falafel fazant feldspar fennel fern ferret ficus fiddle fiets finch firefly fireplace fjord flagship flamingo flint fluit flute footbridge foothill fountain fox foxglove framboos freesia frigate
  frog frost fuchsia fudge furnace fuut galaxy galleon gallium gannet gans gardenia gargoyle garlic garnet gazebo gazelle gecko geit gember geranium gerbil geyser gibbon gieter ginger gingerbread ginkgo giraf giraffe
  gitaar glacier glade gladiator glen gletsjer glove gnome goblin goldfinch gondola gong goose gopher gorge gorilla gorse goshawk goudsbloem goudvis gramophone granite grape grapefruit graphite grasshopper griffon grot
  grotto grouse grove grutto guava guitar gulch gull gully guppy gypsum haai haan haas hagelslag hailstone halibut halo hamer hammer hammock hamster harbour hare harmonica harp harpoon harrier hatchet havik hawk hawthorn
  haystack hazel hazelaar hazelnut headland heath heather hedgehog heide helmet hematite hemlock hermelijn heron herring hert heuvel hibiscus hickory hillside hilltop hippo hoefijzer holly hommel hond honeysuckle honing
  horizon hornbeam hornet horse horseshoe hortensia hourglass huismus hulst hummingbird hummus hurricane hyacinth hydrangea hyena ibex ibis iceberg igloo iguana ijsbeer ijsvogel impala indigo indium inktvis inlet iridium
  iris isle ivy jackal jackdaw jackrabbit jade jaguar jasmine jasper jay jelly jellyfish jeneverbes jester jigsaw jukebox juniper kaars kaas kale kameel kanarie kandelaar kaneel kangaroo karamel karper kastanje kasteel
  kauw kayak kemphaan kerkuil kestrel ketchup ketel kettle keystone khaki kiekendief kieviet kievit kikker kingfisher kite kiwi klaproos klarinet klaver klif klimop klomp knapsack knoflook knoll koala koekje koekoek komeet
  komkommer kompas konijn kookaburra koolmees korenbloem kornoelje kraai kraanvogel krab kraken kreeft kreek krekel krokus kruidnagel kruik kruiwagen kwal kwikstaart ladybug lagoon lantaarn lantern lapis larch larix lark
  lasagna lasso latte laurel lavendel lavendelblauw lavender leek leeuw leeuwerik lelie lemming lemon lemur lentil leopard lepel leprechaun lettuce libel libelle lichen licorice lifeboat lighthouse lijster lijsterbes lilac
  lily limestone limoen linde linden lion lizard llama lobster locket locust loon lotus luchtballon lupin lute lychee lynx macaroni macaw mackerel madelief madeliefje magenta magnesium magnolia magpie mahogany makreel
  malachite mallard mallet manatee mandarijn mandarin mandolin mango mangrove maple marble margriet marigold marionette marlin marmot maroon marsh marten marter marzipan mauve meadow meerkat meerkoet meeuw meidoorn melon
  merel meringue mermaid mesa meteor meteorite mica mier mimosa mistletoe mistral mitten moat mocha mockingbird moeras mole molen mongoose monk monkey monocle monsoon moonbeam moonlight moonrise moonstone moor moose
  moraine mos mosaic mosquito moss mossel mosterd moth mountain mozaiek muesli muffin mug mulberry mule mushroom muskrat mustard myrtle naald nachtegaal narcis narcissus narwhal nebula necklace nectarine nettle neushoorn
  newt nickel nightfall nightingale nijlpaard ninja noodle noorderlicht nootmuskaat nougat nuthatch nutmeg oak oase oasis oatmeal oboe obsidian oceaan ocean ocelot ochre octopus oever oleander olifant olijf olive omelet
  onyx ooievaar opal opossum orangutan orchard orchid orchidee oregano oriole osmium osprey ostrich otter owl oyster paard paardenbloem paddle paintbrush palladium pancake panda pannenkoek pansy panther papaya papegaai
  paprika parachute parakeet paraplu parasol parel parelhoen parrot parsley parsnip partridge pasta patrijs pauw peach peacock peanut pearl pebble pecan peer pelican pelikaan pendulum penguin peninsula peony pepernoot
  pepper peridot perzik peterselie petunia pewter pheasant piano pickle pigeon pillow pimpelmees pindakaas pineapple pinguin pinguïn pinwheel pioen piranha pirate pistachio pizza  plateau platypus plough plum poema
  poes poffertje polder polecat pomegranate pompoen popcorn poplar poppy populier porcupine porpoise porthole potato prairie praline prei pretzel primrose pruim pudding puffin pulley puma pumpkin pyramid pyrite quail
  quarry quartz quasar quay quiche quill quilt quince quokka raaf rabarber rabbit raccoon racket radijs radish  rainbow raindrop rainforest raisin rapids raspberry raven ravine ravioli redwood reef regenboog reiger
  reindeer rhino rhododendron rhubarb ridge rietgors rif ringslang ripple risotto river riverbank rivier robin rocket ronin roodborst roos rooster rosemary rosewood rots rowan rowboat rudder rups saddle saffraan saffron
  sailboat salamander salami salmon samurai sandal sandbank sandbar sandpiper sandstone sapphire sardine savanna savanne saxophone scarecrow scarf scarlet schaap schelp schemering schildpad schol scholekster schommel
  schooner schoorsteen schorpioen schuur scone scooter scorpion screwdriver seagull seahorse sepia sequoia sering serpentine sesame sextant shark sheep shoreline shovel shrew shrimp sienna sinaasappel skunk skylark slang
  sled slee sleet sleigh slipper sloep sloth snail snake sneeuw sneeuwklokje sneeuwvlok snoek snorkel snowball snowdrop snowfall snowflake snowstorm solstice sorbet sorcerer soybean spade spar sparrow spartan spatula
  specht speedboat speer spijker spinach spinazie  spreeuw sprinkhaan spruce spur squid squire squirrel starfish starlight starling steenbok steenuil stekelbaars steppe stier stingray stoel stork strait strand
  strawberry stroopwafel struisvogel summit sunbeam sundial sunflare sunflower sunrise sunset sunstone supernova sushi swallow swamp swan swordfish sycamore syrup taco tadpole taiga tamarind tangerine tanzanite tapioca
  tapir tapuit tarantula teacup teak teal teapot telescope termite tern terrier theepot thicket thimble thistle thrush thunder thunderbolt thyme tiger tijger tipi titanium toad toendra toffee tomaat tomato topaz torenvalk
  tornado torpedo tortelduif tortoise toucan tourmaline tractor trampoline travertine tricycle troll trombone trommel trompet trout trowel truffle trumpet tuba  tulip tulp tuna tundra tungsten turkey turkoois turnip
  turquoise turtle twilight typewriter typhoon uil ukulele ultramarine umber umbrella unicorn unicycle vaas valk vallei valley vanadium vanilla varen varken vase ven vennetje verbena vergeetmij vermilion viaduct vijg
  viking vineyard vink violet violin viool viper vleermuis vlieger vlier vlinder vlot volcano vole vos vulkaan vulture vuurtoren wafel waffle wagon wallaby walnoot walnut walnuts walrus walvis warbler warthog wasabi wasp
  waterfall waterhoen waterlelie watermelon weasel weegschaal weide wetland wezel whale wheelbarrow whirlwind whisk wielewaal wilderness wilg willow windmill windmolen wisteria witlof wizard woestijn wolf wolk wolverine
  wombat woodland woodpecker wren wulp xylophone yacht yak yeti yew yoghurt yogurt yurt zaag zalm zebra zeearend zeehond zeemeeuw zeepaard zeester zeil zeilboot zephyr zeppelin zinc zinnia zircon zonnebloem zonsondergang
  zonsopgang zucchini zuring zwaan zwaard zwaluw`.split(/\s+/));
 return {has:w=>words.has(w)};
})();

// Common family names without spaces and diacritics. Accounts are made from them: an
// initial in front, or one or two letters behind.
const Surnames=(()=>{
 const words=new Set(`aarts abbink abiodun adams adeyemi adriaanse ahmed akkerman alaoui alberts allen almeida alvarez amrani andersen anderson andersson arends arslan asante ashdown aslan aydin baars baker bakker banerjee barbieri bauer
  becker beek beekman benali bennani bennett berg bergen berglund bergstrom bertrand bianchi blanc blokker blom boateng boer boerma boersma bonnet boonstra bosch boschma bose bosman bouzid boyer braun brennan broek broeke
  brouwer brouwers brown bruggeman bruijn bruin bruno burke byrne campbell carter carvalho castellano castillo castro celik cetin chaudhry chen choi chowdhury christensen claassen clark clarke collins colombo conti cooper
  cornelissen correia costa cruz dabrowski damen dang davies davis deboer debruijn degraaf dehaan dejong dekker dekkers deluca demir desai devries diallo diaz dijk dijkstra dlamini dogan doherty dominguez doyle driessen
  drost dubois dupont durand dvorak edwards elamrani eriksen eriksson esposito evans evers faure fernandes fernandez ferrari ferreira fischer fletcher flores fontaine fournier gallagher gallo garcia garnier gerritsen
  gijsbers gijsen giordano girard gomes gomez goncalves gonzalez goosen graaf gray greco green groen groot gruber guerin gupta gutierrez haan haas haddad hall hansen hanssen harris harrison hartman hartmann hassan
  haverkamp haverkort heijden hendriks hendriksen hermans hermsen hernandez heuvel hill hoang hoek hoekman hoekstra hoffman hoffmann hofman hollander holm holmberg horvat huang huber hughes huisman hulst hussain huynh
  ibrahim ionescu iqbal ivanov ivanova jackson jacobs jacobsen james jankowski jansen jansens janssen jimenez johansen johansson johnson johnston jones jong jonge jorgensen jovanovic jung kaminski kang kapoor kara karlsson
  kavanagh kaya keijzer keizer keller kelly kempen kennedy khalil khan kilic king klaassen klaver kleijn klein knol kobayashi koch kolk koning konings kooij kooijman kooistra koopman koopmans korhonen korte koster kovac
  kovacevic kovacs kowalczyk kowalska kowalski kozlowski kramer kroon krueger kruger kruse kuijper kuijpers kuiper kuipers kumar kurt kuznetsov lambert lammers lammertink lang lange langen larsen larsson laurent leeuw
  leeuwarden leeuwen lefebvre lefevre lehmann leroy lewandowski lewis lindberg linden lindgren lindqvist lindstrom lombardi lopes lopez lund lundberg maarten maas macdonald mackenzie madsen maier makinen malik mancini
  mansour marchetti marino markovic marques martens martin martinez martins mazur mbeki mccarthy mehta meier meijer meijers mensah mercier meyer michel miller mitchell mohamed molenaar molnar moore moreau moreira morel
  moreno moretti morgan morris moser moyo mueller mulder muller munoz murphy murray nagy nakamura nandakumar navarro ndlovu nelson neumann nguyen nielsen nieminen nijhuis nikolic nilsen nilsson nkosi noordhoek noordkamer
  novak novotny nowak nowakowski obrien oconnor okafor okonkwo oliveira olsen olsson ooms oosterhuis oosterling oostveen ortega ortiz osei osullivan otten overbeek owusu ozdemir ozturk park parker patel pedersen peeters
  pereira perez persson peters petersen petrov petrova petrovic pham phan phillips pinto poel poort popescu popov popovic postma postuma prins quinn radu rahman ramirez ramos rasmussen reddy reid reinders ribeiro ricci
  richter ridder rietveld rivera roberts robertson robinson rodrigues rodriguez roelofs rogers romano romero rooij roos ross rossi rousseau roux ruiter ruiz russo rutten ryan sahin sanchez sanders santos sasaki sato schaap
  schafer scheffer schenk schipper schippers schmidt schmitz schneider schoenmaker scholten schoonhoven schouten schreuder schroder schroeder schulz schulze schwarz scott shah sharma siddiqui silva simons sinclair singh
  sluis smeets smirnov smit smith smits snijder snijders sokolov sorensen sousa spijker spijkers stam steiner stewart strijker suzuki svoboda swart szabo szymanski takahashi tanaka taylor teixeira terpstra thomas thompson
  timmer timmerman timmermans torres toth tran traore tromp tuin tuinstra turner vandam vandebroek vandenberg vandermeer vandervelde vandeven vandijk varga vazquez veen veenendaal veenstra velde velden veldhuizen
  veldman verbeek verbruggen verhoef verhoeven vermeer vermeulen verschuren vincent vink virtanen visser vliet vogel vogels volkov vonk vries vroom wagenaar wagner walker walsh walstra wang ward watanabe watson weber
  werner wessels westra white whitfield wiersma wijk wijnen willems willemsen williams wilson winter wisniewski witte wojcik wolf wolff wolters wood wouters wozniak wright yamada yamamoto yang yildirim yildiz yilmaz yoon
  yoshida young zhang zhao zhou zielinski zijlstra zimmermann zwart`.split(/\s+/));
 const particle=/^(?:van|vande|vander|vanden|vd|de|der|den|ten|ter|te|el|al|von|di|mac|mc)(?=[a-z]{4})/;
 const memory=new Map();
 // jdevries, ovandalen, bakkerm, kowalskig, m.jansen without its separator.
 function account(v){
  let r=memory.get(v);if(r!==undefined)return r;
  if(/^[A-Z]{6,10}$/.test(v))return !Lexicon.known(v)&&account(v.toLowerCase());
  r=false;
  if(/^[a-z]{5,16}$/.test(v)&&!Lexicon.known(v))for(const base of [v.slice(1),v.slice(2),v.slice(0,-1),v.slice(0,-2)])
   if(words.has(base)&&base.length>3||words.has(base.replace(particle,''))&&particle.test(base))r=true;
  if(!r&&/^[a-z](?:vande[rn]?|van|vd)[a-z]{4,}$/.test(v)&&!Lexicon.known(v))r=true;
  if(memory.size<50000)memory.set(v,r);return r;
 }
 // Two or more parts that hold a given name or a family name: quang.dang, oldenkamp.g,
 // imane_novak, a.dijkgraaf.admin. An address or a file has another ending.
 const tail=/^(?:ext|extern|adm|admin|beheer|svc|priv|da|sa|test|old|tmp|temp|nl|be|van|de|der|den|ten|ter|el|al|von|di|la|le|\d+)$/;
 function personal(v){
  if(/^\p{Lu}\p{Ll}+_\p{Lu}\p{Ll}+$/u.test(v))v=v.toLowerCase();
  // A kind of account in front of a name that is no word of computing: ext.rpostma, gmsa_crm01.
  const kind=/^(?:ext|extern|inhuur|hr|ict|adm|admin|beheer|t[0-2]|usr|gmsa|bot)[._-]([a-z]{3,})\d{0,3}$/.exec(v);
  if(kind&&(/^gmsa/.test(v)||account(kind[1])||words.has(kind[1])||Lexicon.name(kind[1])||!Lexicon.known(kind[1])&&!Roles.strong(kind[1])&&!Roles.weak(kind[1])&&!Roles.seam(kind[1])))return true;
  if(!/^[a-z]+(?:[._-][a-z]+){1,4}\d{0,3}$/.test(v)||v.length<6||v.length>40)return false;
  const parts=v.replace(/\d+$/,'').split(/[._-]/),core=parts.filter(p=>!tail.test(p)&&p.length>1);
  if(!core.length||core.length<parts.length-3||!core.some(p=>Lexicon.name(p)&&!Roles.strong(p)&&!Roles.weak(p)||words.has(p)&&!Lexicon.known(p)||account(p)))return false;
  return core.every(p=>Lexicon.name(p)||words.has(p)||account(p)||!Roles.strong(p)&&!Roles.weak(p)&&!Lexicon.known(p));
 }
 return {has:w=>words.has(w),account,personal};
})();


// Recognizes names that organizations give to devices and accounts by their build-up:
// a role or a number joined to letters that form no ordinary word.
const DeviceNames=(()=>{
 const role=/^(?:pc|laptop|lt|nb|ws|wks|srv|svr|server|dc|fs|sql|db|vm|nas|sw|fw|ap|rt|esx|prn|kiosk|desktop)$/i;
 // A role anywhere in a name of short parts: QRT-MGT-61, core-ap-6.
 const inner=/^(?:pc|lt|nb|ws|wks|srv|svr|dc|fs|sql|db|vm|nas|sw|fw|ap|rt|rtr|esx|hv|prn|prt|print|bkp|mgt|mgmt|mon|file|mail|mx|web|app|api|rds|ts|term|vpn|gw|prx|proxy|lb|dns|dhcp|ldap|log|core|edge|acc|dist|cam|plc|kvm|ups|kiosk|pos|tab|wap|wlc|san|nvr)\d*$/i;
 const plain=/^(?:sha|md|aes|rsa|win|ipv?|https?|tls|ssl|utf|iso|base|eth|ens|eno|tun|tap|wlan|vlan|vsys|port|x|v|k|m|ms|kb|mb|gb|cve|cwe|ta|t|id|uid|gid|pid|tid|log|level|ver|build|rev|page|line|step|phase|stage|type|class|event|case|inc|req|chg|prb|ritm|sctask|ticket|rule|sid|cpu|disk|part|usb|com|lpt|ntlmv|smbv|oauth|datastore|ethernet|vmnic|vmk|loopback|bond|utc|gmt|sprint|week|day|kwartaal|q|versie|version|regel|stap|fase|punt|optie|bijlage|figuur|tabel|poort|dienst|shift|tier|cat|p|s|c|a|b)$/i;
 const camel=w=>w.split(/(?<=[a-z])(?=[A-Z])/);
 const ordinary=w=>!w||plain.test(w)||Lexicon.known(w)||camel(w).length>1&&camel(w).every(x=>x.length<3||plain.test(x)||Lexicon.known(x));
 // Without a role the parts have to look like codes. tax-review-61 and WORD-61 name a rule
 // or a standard at least as often, so those only get a warning.
 const fits=(parts,last)=>{
  const words=parts.slice(0,-1).map(p=>p.replace(/\d+$/,''));
  if(parts.some(p=>inner.test(p)||role.test(p.replace(/\d+$/,''))))return true;
  if(words.some(p=>p.length>4))return false;
  return parts.length>2||!!last[1]||words[0].length<=2&&last[2].length>=4||words[0].length===3&&last[2].length>=5;
 };
 // Logs repeat the same names, so the answer is kept.
 const memory=new Map();
 function kind(token){
  let r=memory.get(token);
  if(r===undefined){r=judge(token);if(memory.size<100000)memory.set(token,r)}
  return r;
 }
 function judge(token){
  const t=token.replace(/\$$/,'');
  // A code for a fault says so: LNK-DOWN-2, E-STOP-3, ERR-KAART-11.
  if(/^[A-Z\d-]+$/.test(t)&&/(?:^|-)(?:ERR|ERROR|FAIL|FAILED|FAULT|DOWN|STOP|JAM|LOST|ALARM|ALERT|WARN|CRIT|TIMEOUT|EMPTY|LOW|HIGH|OFFLINE|DENIED|ABORT|RESET|MAINT|STORING|FOUT|LEEG|VOL)(?:-|$)/.test(t))return null;
  if(t.length<4||t.length>40||/^[\da-f]+$/i.test(t)&&!/^(?:5CD|C02)/.test(t)||!/[A-Za-z]/.test(t))return null;
  // Device names cannot contain an underscore. Service accounts often do.
  // Industrial and building systems do: PLC_HAL7_31. So do names with an environment.
  if(/^(?:PLC|HMI|SCADA|BMS|CAM|RTU|DCS|KVM|UPS|PDU|IOT|DVR|NVR|PRT|PRN|SRV|SW|FW|AP|DC|FS)_[A-Z]+\d*(?:_\d{1,3}[A-Z]?)?$/i.test(t)&&/\d/.test(t)||Roles.environment(t))return 'host';
  // A line, a hall or a room with a number: SCAN_LINE3_42, ward9-cart2, POORT2-DELFT.
  if(room.test(t)||line.test(t)||pooled.test(t)||coded.test(t)||joinedName.test(t)&&!/(?:Error|Exception|Failed|Failure|Event|Service|Policy|Rule|Profile|Job|Task|Queue|Manager|Config|Settings|Update|Agent|Status|Type|Name|Mode|Test|Client|Handler|Factory|Request|Response|Offline|Online|Down|Alert)$/.test(t))return 'host';
  // A god, a planet or a star with a number, and site-role-number: atlas41, del-file-27.
  const themed=/^([a-z]{3,})(?:\d{1,4}|-[a-z])$/i.exec(t);if(themed&&Roles.theme(themed[1])&&!Products.certain(themed[1]))return 'host';
  const site=/^([a-z]{2,5})-([a-z]{2,5})-\d{1,3}$/i.exec(t);if(site&&inner.test(site[2])&&!Roles.thing(site[1])&&!Products.known(site[1])&&!inner.test(site[1]))return 'host';
  // A service with a number, a site or an environment in between: mongo-w22, ap-k8-dmz-17,
  // dns034. And a kind of device with a hexadecimal code: hmi-be65b3.
  if(service(t)||staged.test(t)||roomed.test(t)||combined.test(t)||owned.test(t)&&!/^(?:shared|spare|loan|test|demo|company|new|old|gast|leen|reserve)/i.test(t)||/^[a-z]{3,6}-(?=[\da-f-]*\d)[\da-f]{4}-[\da-f]{2}$/.test(t)||/^(?:thin|zero|vdi|kiosk|node|edge|term)(?=[\da-f]*\d)[\da-f]{4}$/.test(t)||numbered.test(t)||/^(?:hmi|plc|cam|sensor|node|srv|vm|gw|ap|sw|prn|prt|nas|term|kiosk|pc|ws|host|iot|esp\d*)-(?=[\da-f]*\d)(?=[\da-f]*[a-f])[\da-f]{6}$/.test(t)||/^(?:NB|WS|PC|LT|TAB|DT|TC|LAP|WKS)[-_]?(?=[A-Z\d]*\d{4})[A-Z\d]{5,8}$/.test(t)||/^(?:PRN|PRT|LBL|SRV|SW|FW|AP|TERM|CAM|SCAN|KIOSK|HMI|PLC|MR|TV)_[A-Z\d]{2,8}[-_]\d{1,3}$/i.test(t)||/^(?:APP|DB|WEB|VM|NAS|SAN|DC|HV|ESX|FILE|MAIL|SQL|WS|PC|NB|LT|TAB|GW|RTR|UPS|KVM)_[A-Z\d]{2,14}[-_]\d{1,3}$/.test(t)||pool.test(t)||coordinate.test(t)||compact.test(t)&&!Lexicon.known(t.replace(/\d.*/,'')))return 'host';
  if(/^svc[-_.][a-z]/.test(t)||/^[a-z]{3,}[-_]svc\d{0,2}$/.test(t)||Surnames.personal(t))return 'account';
  // surname_initial, and host-90417.
  // A place and a number in one word: werkplaats14, receptie-pc24. A first name with a number: anna58.
  if(/^(?:[a-z]{0,10}(?:kamer|zaal|lokaal|balie|kantoor|ruimte)|kassa|loket|receptie|reception|magazijn|werkplaats|loods|expeditie|archief|kantine|keuken|lounge|lobby|apotheek|bibliotheek|warehouse|canteen|kitchen|library|pharmacy)(?:-?\d{1,3}|-(?:pc|laptop|tablet|scan|print|tv|kiosk|terminal)\d{0,3})$/.test(t))return 'host';
  if(/^(?:vdi|thin|wks|desk|lap)\d{3,5}$/i.test(t))return 'host';
  const first=/^([a-z]{4,})\d{1,4}$/.exec(t);if(first&&Lexicon.name(first[1])&&!Products.known(first[1]))return 'account';
  // A program that signs in with an account of its own.
  if(/^[a-z]{4,}(?:-[a-z]{3,})?-bot$/.test(t))return 'account';
  // A prefix for temporary, external or personal accounts in front of a name.
  const prefixed=/^(?:x|tmp|temp|ext|usr|beh|adm|svc|sa|a)[._-]([a-z]{4,})\d{0,3}$/.exec(t);if(prefixed&&!Lexicon.known(prefixed[1])&&!Products.known(prefixed[1])&&!Roles.thing(prefixed[1]))return 'account';
  const suffixed=/^([a-z]{3,})\d{0,3}[._-](?:admin|adm|ext|svc|priv|beheer|test|da|sa)$/.exec(t);if(suffixed&&(Lexicon.name(suffixed[1])||!Lexicon.known(suffixed[1])||/[._-](?:admin|adm|beheer)$/.test(t)&&!Lexicon.certain(suffixed[1]))&&!Products.known(suffixed[1])&&!Roles.thing(suffixed[1])&&!Roles.host(suffixed[1]))return 'account';
  const own=/^([a-z]{4,})_[a-z]$/.exec(t);if(own&&!ordinary(own[1])&&!Lexicon.known(own[1]))return 'account';
  if(/^(?:host|srv|svr|server|vm|pc|laptop|desktop|kassa|term|terminal)-?\d{3,6}$/i.test(t))return 'host';
  if(t.includes('_'))return /^(?:svc|sa|adm|srv)_[a-z][\w.]*$/i.test(t)?'account':null;
  // Phones and laptops get the name of their owner: Annas-iPad, MacBook-van-Anna.
  if(/^(?:[A-Z]\p{L}+s?-(?:iPhone|iPad|MacBook(?:-Pro|-Air)?|MBP|iMac|Galaxy|Pixel|Surface|ThinkPad|Laptop|PC)|MAC-[A-Z]{4,}|(?:iPhone|iPad|MacBook|MBP|iMac|Galaxy|Pixel|Surface|ThinkPad|LAPTOP|Laptop|DESKTOP|Desktop|PC)(?:-(?:van|of|von|de))?-\p{Lu}\p{L}+)$/u.test(t)&&!/-(?:Pro|Air|Mini|Plus|Max|Ultra|Studio|Go|Tab|Book|Management|Manager|Policy|Profile|Image|Client|Standard|Default|Security)$/i.test(t))return 'host';
  // Cloud machines, and names with the site behind a dot: gw8.del.
  if(/^i-[\da-f]{8}(?:[\da-f]{9})?$/.test(t))return 'host';
  // Default names: Windows setup, phones with their hardware address, serial numbers of
  // Apple, Lenovo and HP, and a short prefix with an asset number.
  if(/^(?:WIN|DESKTOP|LAPTOP)-[A-Z\d]{6,11}$/.test(t)&&/\d/.test(t)||/^(?:SEP|ATA|NPI|BRN|BRW|VGC|AN)[\dA-F]{8,12}$/.test(t)||/^(?:C02|FVF|C1M|PF|MXL|CZC|5CG|5CD|2UA|R9)[A-Z\d]{6,9}$/.test(t)&&/[A-Z]{3}|\d[A-Z]+\d/.test(t)||/^(?:NB|WS|LT|PC|SV|DT|TC|WKS|WST|LAP|DSK|NBK)\d{3,6}$/i.test(t))return 'host';
  if(/^(?:pc|ws|lt|nb|ast|asset|eq|lap|wks)-[a-z]{2,3}-\d{4,7}$/i.test(t))return 'host';
  const parts=t.split('-').filter(Boolean);
  // A device role with a number, such as hall-sw-3-a2.
  if(parts.length>2&&parts.length<6&&parts.some(p=>/^(?:sw|fw|rtr|ap|esx|esxi|srv|dc|prn|prt|hv|nas)\d*$/i.test(p))&&/\d/.test(t))return 'host';
  if(parts.length>1){
   if(parts.length>5)return null;
   if(/^(?:adm|a|t[012]|ext|svc|sa)$/i.test(parts[0])&&/^[a-z][a-z.]{2,}\d*$/i.test(parts.slice(1).join('-'))&&!ordinary(parts[1].replace(/\d+$/,'')))return 'account';
   if((role.test(parts[0])||role.test(parts.at(-1)))&&!(parts.length===2&&/^(?:server|desktop)$/i.test(parts[0])&&ordinary(parts[1])))return parts.every(p=>/^(?:sql|db|server|desktop|vm|ap)$/i.test(p))?null:'host';
   const last=/^([a-z]*)(\d{1,6})$/i.exec(parts.at(-1));
   // Letters-code-number, such as AMS-LT0231. Standards and events use ordinary words.
   if(last&&fits(parts,last)&&!parts.slice(0,-1).every(p=>ordinary(p.replace(/\d+$/,'')))&&(!last[1]||!plain.test(last[1])||role.test(last[1]))&&/^[A-Z0-9_-]+$|^[a-z0-9_-]+$/.test(t))return 'host';
   return null;
  }
  if(/^[a-z]\d{5,8}$/i.test(t))return 'account';
  // A site, a role and a number in one word: AMS2FS04.
  if(/^[A-Z]{2,5}\d{0,2}(?:DC|FS|SQL|NAS|SAN|PBX|SRV|WEB|APP|DB|ESX|HV|TS|RDS|PRN|PRT|DNS|DHCP|VPN|FW|SW|RTR|AP|MX|EXCH|WSUS|SCCM|CTX|VDI|BKP|MON)\d{2,3}$/.test(t))return 'host';
  const m=/^([a-z]{3,})(\d{1,4})$/i.exec(t);
  if(!m||ordinary(m[1])||!/^[A-Z]+$|^[a-z]+$/.test(m[1]))return null;
  // hofdc04: a site code followed by a role.
  const tail=/(?:dc|fs|srv|svr|ws|lt|pc|db|sql|vm|nas|web|app|mail|mx|exch|esx|fw|sw|prn)$/i.exec(m[1]);
  return tail&&m[1].length-tail[0].length>=2||/^vm/i.test(m[1])||/^[A-Z]+$/.test(m[1])?'host':null;
 }
 const served=/^(?:pg|ora|mongo|elk|kafka|redis|ceph|hpc|ldap|dns|ntp|sftp|ftp|smtp|imap|dhcp|radius|git|proxy|vpn|lb|ap|sql|db|mq|web|app|api|mail|mx|file|fs|print|prt|prn|hmi|plc|srv|nas|san|bkp|mon|rtr|sw|fw|gw|esx|hv|vm|k8s|jump|bastion|term|rds|ts|cam)(?:-(?=[a-z\d]*[a-z])[a-z]{1,5}\d{0,2}){1,2}-?\d{2,3}$|^(?:pg|ora|mongo|elk|kafka|redis|ceph|hpc|ldap|dns|ntp|sftp|ftp|smtp|imap|dhcp|radius|git|proxy|vpn|lb|ap|mq|web|mail|mx|fs|print|prt|prn|hmi|plc|srv|nas|san|bkp|mon|rtr|sw|fw|gw|esx|hv|term|rds|cam)-[a-z]?\d{2,3}$/;
 // mes-prd-c, lijn7_hmi_c: a system, its environment or kind, and one letter or a number.
 const staged=/^[a-z]{2,8}\d{0,2}[-_](?:prd|prod|prod?|tst|test|acc|acpt|dev|uat|stg|hmi|plc|scada|srv|sql|web|app|db)[-_](?:[a-z]|\d{1,3}|[a-z]\d{1,2})$/;
 // R284-PC14, HAL7_PC_38, k522-ws3: a room or a hall with a machine in it.
 const roomed=/^[A-Z]{1,6}\d{1,4}[-_](?:PC|WS|LT|NB|TC|PRT|PRN|AP|SW|CAM|TAB|TV|HMI|KIOSK|DESK|LAPTOP|SCAN|TERM)[-_]?\d{0,3}$|^[a-z]{1,6}\d{1,4}-(?:pc|ws|lt|nb|tc|prt|prn|ap|cam|tab|tv|hmi|kiosk|desk|laptop|scan|term)\d{0,3}$/;
 // webfront27, fileserver-14, mailgw7, printsrv4.
 const combined=/^(?:web|file|print|mail|db|app|jump|proxy|vpn|backup|log|term|time|auth|dns|data|media|cache|build)(?:front|server|srv|svr|box|gw|host|gate|way|node|hub|store)-?\d{1,3}$/;
 // MBP-banerjee, siphos-macbook: a personal device with the name of its owner.
 const owned=/^(?:MBP|MBA|MacBook|iPad|iPhone|iMac|Surface|Pixel|Galaxy|ThinkPad)-[a-z]{3,}$|^[a-z]{3,}-(?:macbook|iphone|ipad|imac|mbp|thinkpad|surface|laptop|tablet)$/;
 // file-limit-75 names a setting: the word in the middle is no site.
 const service=t=>served.test(t)&&!t.split('-').slice(1,-1).some(w=>/^[a-z]{4,}$/.test(w)&&(Terms.strong(w)||Terms.weak(w)||Roles.thing(w)));
 const numbered=/^(?:dns|ldap|ftp|sftp|smtp|imap|ntp|dhcp|git|db|web|mail|mx|file|proxy|vpn|nas|mongo|redis|kafka|elk|radius)\d{2,3}$/;
 // Forms that need no support from the words around them.
 const line=/^[A-Z]{2,5}_(?:(?:LINE|LIJN|HALL?|DOCK|BLDG|GEB|UNIT|ZONE|CELL?|AREA|FLOOR|VERD|ROOM)\d+(?:_\d+)?|(?:VLEUGEL|BLOK|ETAGE|HAL|HALL|DOCK|GEBOUW|ZAAL|KAMER|LIJN|LINE|LOODS|ROOM|FLOOR|WING|BLOCK|GATE|POORT|BALIE|KASSA)_\d+)$/;
 const room=/^(?:[a-z]*(?:ward|zaal|room|kamer|lokaal|hal|balie|kantoor|gebouw|ruimte|studio|office)|lok|gang|poort|etage|floor|desk|bay|dock|gate|lane|kassa|loket|receptie|reception|magazijn|werkplaats|loods|expeditie|archief|kantine|keuken|lounge|lobby|lab|labo|atelier|garage|kelder|zolder|vleugel|warehouse|store|shop|canteen|kitchen|archive|building|wing)-?[A-Z]?\d+(?:\.\d+)?-[A-Z]{2,}\d*$/i;
 const personal=/^(?:[A-Z]\p{L}+s?-(?:iPhone|iPad|MacBook|MBP|iMac|Laptop|PC)|(?:iPhone|iPad|MacBook|MBP|iMac|MAC|Laptop|LAPTOP|DESKTOP|PC)-(?:(?:van|of|von|de)-)?\p{Lu}\p{L}{2,})$/u;
 // Machines that a pool creates by itself: runner-4f1b0c. And NODE_FILE_09.
 // node-gpu-7-f80f59-8, gke-main-3-59a7d3-10: a pool names its machines like this.
 const pool=/^(?:node|vmss|aks|gke|eks|worker|pool|runner|instance|ip|vm)(?:-[a-z\d]+){1,3}-(?=[\da-f]*\d)[\da-f]{5,8}(?:-\d{1,3})?$/;
 // 54atelier-pc8, 3westws3: a floor or a room, a place and a kind of machine.
 const coordinate=/^\d{1,3}[a-z]{3,14}-?(?:pc|ws|tc|lt|nb|prt|prn|ap|cam|tv|kiosk|tab|laptop|desktop)\d{1,3}$/i;
 // plvw277p: country, system, service, a number and the environment.
 const compact=/^[a-z]{4}\d{3}[ptado]$/;
 const pooled=/^(?:runner|worker|pool|agent|edge|node|builder|vm|host|srv|instance|gke|aks|eks|vmss)-(?=[\da-f-]*\d)(?:[\da-f]{6,12}|[\da-f]{4}-[\da-f]{4})$/,coded=/^(?:NODE|VM|APPL|APP|SRV|SERVER|HOST|SITE|LOC)_(?:[A-Z]{2,3}|FILE|MAIL|PRINT|DATA|CORE|EDGE|PROXY|BACKUP|TERM|LDAP|DHCP)_\d{1,3}$/;
 // PrintServerCentral: a machine word inside, a place or an order behind it.
 const joinedName=/^(?:[A-Z][a-z]{2,}){1,2}(?:Server|Host|Hub|Node|Box|Gate|Gateway|Store|Relay|Proxy|Router|Switch|Station|Terminal|Scanner|Printer|Machine|Desk|Core|Edge)(?:[A-Z][a-z]{2,}|\d{1,3})$/;
 // Phones with their hardware address and serial numbers of Apple, Lenovo and HP.
 const serial=/^(?:SEP|ATA|NPI|BRN|BRW|VGC|AN)[\dA-F]{8,12}$|^(?:C02|FVF|C1M|PF|MXL|CZC|5CG|5CD|2UA|R9|MJ0)(?=[A-Z\d]*\d)(?=[A-Z\d]*[A-Z])[A-Z\d]{5,9}$/;
 // A role, a place or an owner in the name itself.
 const formal=t=>service(t)||staged.test(t)||roomed.test(t)||combined.test(t)||owned.test(t)||pool.test(t)||coordinate.test(t);
 return {kind,formal,strong:t=>kind(t)==='host'&&(serial.test(t)||personal.test(t)||room.test(t)||line.test(t)||pooled.test(t)||coded.test(t)||joinedName.test(t)||Roles.environment(t)||/^(?:WIN|DESKTOP|LAPTOP)-[A-Z\d]{6,11}$/.test(t)||/^(?:NB|WS|LT|PC)\d{4,6}$/i.test(t))};
})();

// Endings of real domain names. Program names and namespaces share the dotted form.
const DomainNames=(()=>{
 const long=/\.(?:com|net|org|info|biz|edu|gov|mil|int|arpa|cloud|online|shop|site|store|tech|top|xyz|club|live|icu|pro|app|dev|digital|group|agency|services|solutions|support|systems|network|email|link|click|world|today|space|website|amsterdam|frl|gent|brussels|vlaanderen|local|lan|corp|internal|intern|intra|intranet|home|private|domain|ad|example|test|invalid)$/i;
 // Documentation and schema addresses that occur in every log of a product.
 const shared=/^(?:(?:schemas|login|learn|docs|support|www|update|graph|management|portal|go)\.)*(?:microsoft\.com|microsoftonline\.com|windowsupdate\.com|w3\.org|xmlsoap\.org|oasis-open\.org|ietf\.org|mitre\.org)$|^(?:[a-z0-9-]+\.)+amazonaws\.com$/i;
 const real=v=>long.test(v)||/\.[a-z]{2}$/i.test(v);
 return {real,shared:v=>shared.test(v)};
})();
