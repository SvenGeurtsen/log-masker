// Words that people like to give to machines, accounts and rooms, as RFC 1178 describes:
// animals, plants, stones, food, landscapes, weather, objects. English and Dutch. A log
// hardly uses them for anything else. Words with a meaning in computing are left out.
const NameThemes=(()=>{
 const words=new Set(`aansteker aap aardappel aardbei aardbol aardvark abacus abrikoos abyss acacia accordion achtbaan acorn afterglow agate alabaster albatross alder alligator almanac almond almonds alpaca amaranth amaryllis amazonite
  amethyst anaconda ananas anemone angelfish anise anorak ansjovis anteater antelope anvil apatite appel apricot apron aquamarine archipelago armadillo armchair arroyo artichoke asparagus aspen aster asteroid atoll augurk
  avalanche aventurine avocado axe azalea azurite baai baars backpack badger badlands bagel bakje balaclava balkon ballon balloon bamboo banaan banana bandana banjo banshee banyan baobab barley barometer barracuda basalt
  basil basilisk bassoon bathtub bayou beach beanie beaver beer beetle begonia beret beryl beuk bever bezem bezemkast binoculars birch biscuit bison blackbird blanket bloempot blossom bluebell blueberry bluebird bluebonnet
  bluff boar bobbin bobcat boeg boei boekenkast boemerang bog bonfire bonnet bookend boomerang boomgaard boomhut boomklever bootje borstel bosbes bosuil boterbloem boterham boulder bowtie boxwood braam bracelet bramble
  branding brandnetel breeze briar bril brioche broccoli bromfiets bromvlieg broodplank broodrooster brook broom brownie buckle buffalo bugle buidel buizerd bulldog bumblebee bungalow burgundy burrito butte butter
  buttercup butterfly buzzard cabbage cabin cactus calliope camel camellia canary candelabra candle canoe canteen canyon capybara caracal carafe caramel caravan cardamom cardigan caribou carnation carnelian carousel
  carriage carrot cashew castanet castle catapult caterpillar catfish cathedral cauldron cauliflower cavern cedar celery cello censer centaur cerberus chaise chalcedony chalet chalice chameleon chandelier chapel chariot
  charon cheddar cheese cheetah cherry chessboard chestnut chickadee chicken chili chimera chimpanzee chinchilla chipmunk chisel chocolate chopstick chrysanthemum chrysoprase chutney cicada cider cinnamon cistern citrine
  citroen clam clarinet clematis cliff clog clove clover coast coaster cobalt cobra cobweb cockatoo cocoa coconut colander comet condor conifer constellation coral coriander corkboard corkscrew cormorant cornflower corset
  cosmos cottage cougar cove coyote crab cradle cranberry crater crayon creek crescent cricket crimson crocodile crocus croissant crow crowbar crown crucible crumble cuckoo cucumber cufflink cumin curlew currant cushion
  custard cutlass cyan cyclone cyclops cymbal cypress dadel daffodil dageraad dagger dahlia daisy dakpan dale dandelion dauw daybreak decanter deer deken delphinium desert deurbel deurmat dewdrop diamond dijk dinghy dingo
  diorama distel dobbelsteen dobber doedelzak dogwood dolfijn dolomite dolphin donkey doorbell doormat dormouse dove draaimolen draak dragon dragonfly drawbridge dreidel driehoek drizzle dryad duck duif duin dulcimer
  dumpling dune dusk dustpan dwarf dweil eagle earmuff easel ebony echidna ecru edelweiss eekhoorn eel eend eetkamer egel eggplant egret eierdop eik eikel eiland ekster eland elderberry elephant elk elm emerald emmer
  emmertje emu epidote equinox ermine erwt esdoorn espresso estuary etui eucalyptus eyeglass ezel fakkel falafel fazant feldspar fennel fern ferret ficus fiddle fiets fietsbel figurine finch firefly fireplace fjord
  flagship flamingo flask flint flintlock fluit fluorite flute footbridge foothill footstool forsythia fountain fox foxglove foxtail framboos freesia frigate frisbee frog frost fuchsia fudge furnace fuut galaxy galena
  galleon gallium galoshes gannet gans gardenia gargoyle garlic garnet gavel gazebo gazelle gecko geit gember geranium gerbil geyser gibbon gieter ginger gingerbread ginkgo giraf giraffe gitaar glacier glade gladiator
  gladiolus glen gletsjer glijbaan glove gnome goblet goblin goldenrod goldfinch golem gondola gong goose gopher gordijn gorge gorilla gorse goshawk goudsbloem goudvis gown grammofoon gramophone granite grape grapefruit
  graphite grasshopper griffon grinder grot grotto grouse grove grutto guava guitar gulch gull gully guppy gypsum gyroscope haai haan haas hagelslag hailstone hairpin halibut halo hamer hammer hammock hamster hangmat
  harbour hare harmonica harp harpoen harpoon harrier hatbox hatchet havik hawk hawthorn haystack hazel hazelaar hazelnut headland heath heather hedgehog heide heirloom hellebore helmet hematite hemlock hengel hermelijn
  heron herring hert heuvel hibiscus hickory hillside hilltop hippo hoed hoefijzer holly hollyhock hommel hond honeydew honeysuckle honing hooivork hookah horizon hornbeam hornet horse horseshoe hortensia hourglass
  houtblok howlite huginn huismus hulst hummingbird hummus hurricane hyacinth hydrangea hyena hypnos ibex ibis iceberg igloo iguana ijsbeer ijspegel ijsvogel impala indigo indium inkpot inktvis inlet iridium iris isle ivy
  jackal jackdaw jackrabbit jade jaguar jasmine jasper jay jelly jellyfish jeneverbes jester jigsaw jojo jonquil jukebox jumper juniper kaars kaas kachel kale kaleidoscope kameel kanarie kandelaar kaneel kangaroo karaf
  karamel karper kastanje kasteel kauw kayak kazoo kemphaan kerkuil kestrel ketchup ketel kettle keyhole keystone khaki kiekendief kiepkar kieviet kievit kikker kiln kilt kingfisher kist kite kiwi klaproos klapstoel
  klarinet klaver kleed klif klimop klomp knapsack knocker knoflook knoll koala koekje koekoek koffer koffiekan koffiemolen komeet komkommer kompas kompasroos konijn kookaburra kookpot koolmees koord korenbloem kornoelje
  kraai kraal kraanvogel krab kraken kreeft kreek krekel krijtbord krokus kroon kruidnagel kruik kruiwagen kruk kunzite kurk kussen kwal kwikstaart kyanite laars labradorite ladybug lagoon lampion lampshade lantaarn
  lantaarnpaal lantern lapis lappendeken larch larimar larix lark larkspur lasagna lasso latte laurel lavendel lavendelblauw lavender lazuli lectern leek leeuw leeuwerik legging legpuzzel lelie lemming lemon lemur lentil
  leopard lepel leprechaun lettuce leunstoel libel libelle lichen licorice lifeboat lighthouse lijster lijsterbes lilac lily limestone limoen linde linden lion lizard llama lobelia lobster locket locust loep loon lotus
  lozenge luchtballon luifel lunchbox lupin lute lychee lynx macaroni macaw mackerel madelief madeliefje magenta magnesium magnolia magpie mahogany makreel malachite mallard mallet manatee mand mandarijn mandarin mandolin
  mango mangrove mantel maple marble margriet marigold marimba marionette marlin marmot maroon marsh marten marter marzipan masker matchbox mauve meadow medaille meerkat meerkoet meeuw meidoorn melon merel meringue mermaid
  mesa meteor meteorite metronome mica midgard mier milkweed mimosa minotaurus mistletoe mistral mitten mjolnir moat moccasin mocha mockingbird moeras mole molen molensteen mongoose monk monkey monocle monsoon moonbeam
  moonlight moonrise moonstone moor moose moraine morpheus mos mosaic mosquito moss mossel mosterd moth mountain mozaiek muesli muffin mug mulberry mule muninn mushroom muskrat mustard muts muziekdoos myrtle naaimachine
  naald nachtegaal nachtkastje narcis narcissus narwhal nasturtium nebula necklace nectarine nettle neushoorn newt nickel nightfall nightingale nijlpaard ninja noodle noorderlicht nootmuskaat nougat nutcracker nuthatch
  nutmeg nymph oak oase oasis oatmeal oboe obsidian ocarina oceaan ocean ocelot ochre octopus oever ogre oilcan oleander olielamp olifant olijf olive omelet onyx ooievaar oorbel opal opossum orangutan orchard orchid
  orchidee oregano oriole osmium osprey ostrich otter overcoat owl oxalis oyster paard paardenbloem paddle padlock paintbrush palladium pancake panda pannenkoek pansy panther pantoffel papaya papegaai paprika parachute
  parakeet paraplu paraplubak parasol parchment parel parelhoen parka parrot parsley parsnip partridge pasta patrijs pauw pavilion peach peacock peanut pearl pebble pebbles pecan peddel peer pegboard pelican pelikaan
  pendule pendulum penguin peninsula pennyroyal peony pepermolen pepernoot pepper pepperpot percolator peridot perzik peterselie petunia pewter pheasant piano pickle picnic pigeon pijl pillow pimpelmees pindakaas pineapple
  pinguin pinguïn pinwheel pioen pipette piranha pirate pistachio pitcher pixie pizza placemat plank plateau platypus plough plum poema poes poffertje polder polecat pomegranate pompoen poncho popcorn poplar poppenkast
  poppy populier porcupine porpoise porselein porthole postcard potato potholder potlood pottery prairie praline prei pretzel primrose pruim pudding puffin pulley puma pumpkin puppet pyramid pyrite quail quarry quartz
  quasar quay quiche quill quilt quince quiver quokka raaf rabarber rabbit raccoon racket radijs radish ragnarok rainbow raincoat raindrop rainforest raisin ramekin rammelaar ranunculus rapids raspberry rattle raven ravine
  ravioli redwood reef regenboog reiger reindeer rekenraam rhino rhododendron rhubarb ridge rietgors rif ringband ringslang ripple risotto river riverbank rivier robin rocket rolstoel ronin roodborst roos rooster rosemary
  rosewood rots rowan rowboat rudder rugzak rups rutile saddle saffraan saffron sailboat salamander salami salmon sambabal samurai sandal sandals sandbank sandbar sandpiper sandstone sapphire sardine satyr saucer savanna
  savanne sawhorse saxophone scabbard scarecrow scarf scarlet schaakbord schaap schaar schatkist schelp schemering schemerlamp schilderij schildpad schoen schol scholekster schommel schooner schoorsteen schorpioen schort
  schuur scone scooter scorpion screwdriver scythe seagull seahorse seesaw selenite sepia sequoia sering serpentine servet sesame sextant shark shawl sheep shoreline shovel shrew shrimp sienna sieve sinaasappel sjaal
  skelter skunk skylark slang sled slee sleet sleigh sleipnir sleutelgat slinger slipper sloep sloth snail snake snapdragon sneaker sneeuw sneeuwklokje sneeuwschuiver sneeuwvlok snoek snorkel snowball snowdrop snowfall
  snowflake snowglobe snowstorm sodalite soeplepel solstice sombrero sorbet sorcerer soybean spaarpot spade spar sparrow spartan spatula specht speedboat speer spijker spijkerbroek spinach spinazie spinel spreeuw
  springtouw sprinkhaan spruce spur spyglass squid squire squirrel stapler starfish starlight starling steenbok steenuil stekelbaars steppe stier stingray stoel stoomboot stopwatch stork strait strand strawberry
  strijkijzer strik stroopwafel struisvogel stuiter suitcase summit sunbeam sundial sunflare sunflower sunrise sunset sunstone supernova sushi swallow swamp swan sweater swordfish sycamore syrup taco tadpole tafelkleed
  taiga tamarind tamboerijn tambourine tangerine tankard tansy tanzanite tapioca tapir tapuit tarantula teacup teak teal teapot teaspoon tektite telescope termite tern terrier theedoek theekan theelepel theepot thermos
  thicket thimble thistle thrush thunder thunderbolt thyme tiara tiger tigereye tijger tipi titanium toad toendra toffee tomaat tomato tondel toolbelt topaz torenvalk tornado torpedo tortelduif tortoise toucan tourmaline
  toverstaf tractor trampoline travertine trechter tribune tricycle trillium trinket trivet troll trombone trommel trompet trophy trout trowel truffle trui trumpet tuba tulip tulp tuna tundra tungsten tureen turkey
  turkoois turnip turquoise turtle tuxedo tweezers twilight typewriter typhoon uil ukulele ultramarine umber umbrella unicorn unicycle vaandel vaas valk valkyrie vallei valley vanadium vanilla varen varken vase ven
  vennetje verbena vergeetmij vergiet vermilion verrekijker viaduct vijg viking vineyard vingerhoed vink violet violin viool viper vishaak vlag vlaggenmast vleermuis vlieger vliegtuig vlier vlinder vlot vogelhuis volcano
  vole vos vouwfiets vulkaan vulpen vulture vuurtoren waaier wafel waffle wagon waistcoat wallaby walnoot walnut walnuts walrus walvis wandelstok warbler wardrobe warthog wasabi washboard wasknijper wasp watchtower
  waterfall waterhoen waterkan waterlelie watermelon waterrad waterwheel weasel weathervane weegschaal weide wekker wetland wezel whale wheelbarrow whirlwind whisk wieg wielewaal wielklem wigwam wilderness wilg willow
  windchime windmill windmolen wisteria witlof wizard woestijn wolf wolk wolverine wombat woodland woodpecker wreath wren wulp xylophone yacht yak yarrow yeti yew yoghurt yogurt yurt zaag zaklamp zalm zandloper zebra
  zeearend zeehond zeemeeuw zeepaard zeepbel zeepkist zeester zeil zeilboot zeolite zephyr zeppelin zinc zinnia zircon zonnebloem zonnebril zonnewijzer zonsondergang zonsopgang zucchini zuring zwaan zwaard zwaluw
  zweefvliegtuig zwemband`.split(/\s+/));
 return {has:w=>words.has(w)};
})();

// Given names in lower case, as people use them for an account. Names that are a common word
// as well, such as mark and rose, are left out.
const GivenNames=(()=>{
 const words=new Set(`agnieszka alexander annelies annemarie arjan babette barend bernadette carolien catharina christiaan christina cornelia corinne daphne diederik dominique elisabeth esmeralda evelien everdien floortje florian frederique gabriela gerard gerardus giacomo gerlinde godfried hanneke hubert jacoba jacqueline jeanette johanneke jozef katharina leendert liesbeth lisette madelief magda margaretha marianne marijke marleen martijn mathilde maurits monique natasja nicole patricia philippine reinier roderick rosemarie rutger sebastiaan stefanie suzanne theodoor valentijn veronique wendeline wilhelmina willemien wendy yolanda aad aart abby abe ady aida aldo alec alfie ali alia alina allie alma alva aly amir amos amy ana andre andy anil anita anja anka anna ans anya arend arie arlo armin arne artie arun asa asha asif astrid ate
  auke aya ayla azra baba basil bauke bea becky bella benji benny beno bep bert bess beth bets betsy bette bianca bilal bob bodil bogdan bonne boris brent brett brit britt bruno buddy caleb camila candy cara carla
  carlo carol cas cassie cato cecil cees celia chad chen cher chico chloe cindy ciro claire clara cleo cliff clive cobi cody cokky colin connor cor cora corey corry cyril cyrus dado dalia damian dana dani danny
  dario darren dave david dawid dean debby dela denis denise dev devi dex diana dido diego dies dieuw dik dina dino dirk dixie donna dora dorian doris doug douwe dre duncan dylan eamon edda eddie eddy edgar edith
  edwin eefje eelco eelke eeltje efe egon eileen einar elena elia elias elijah elio elisa eliza elke ella elle ellen ellie elliot ellis elly elma elmer elmo elsa elton elvis emiel emil emin emir emma emmy emre
  engel ennio enzo erica erin erna ernie erwin esra ester ethan etta eugen eva evan evi evie evren ewoud ezra fabio faith fatih fatma fay fedde feike felix fem fenna fidel fieke fien filip fiona flip flora floyd
  fokke fokko fopke foske frans fred freek freya frida frieda frits froukje gabby gareth gary gavin gea geesje geke gemma geno georg gepke gerben gerd gerda gerrie gerry gianni giel gigi gina gino gitta gitte
  giulia glenn gloria goos goran greet greg gregor greta grietje gunnar gus gustav gwenn gwyn hajo hakan hamid hamza hank hanna hanne hannie hans harald harm harrie hasan hassan hedda heidi hein heino heinz
  heleen helen helga hella helmut henk henny hessel hetty hielke hilda hiro hiske holger homer horst huda hugh hugo huib ian ibo idris idske iefke ieke igor ilan ilse ilya imke ineke inga inge ioan ira
  irena irene irina irma isa isaac ismail ite ivan ivana ivo jaap jabari jacek jacob jaime jamal jamie jan jana janek janis jannie jantje jared jarno jasmijn jason javier jaya jean jed jef jeff jelte jenna jenny
  jens jeremy jerry jess jesse jesus jetske jetta jikke jip jiri jitske joan jochem jodie joel joey john joke jolien jon jonah jonas joost jordi jorge jorn jort jose josef josje juan judith judy jules julia julio
  jurgen juul kaan kaat kai kamal kara karel kari karin karl karla karol kasia kasper katie katja kavya kayla keith kelly kemal ken kenny kerry kevin khalid kian kick kiki kim kira klaas klaske kofi koji kojo koos
  krijn kris kyle lana lara larry lars lasse laszlo laura lauri layla lea leah leen leif lena lenny leo leon leroy leslie lev levi lewis lia liam lidy lien lies liesje lieve lijs lila lilly lina linda lineke
  lionel lisa lisbet lise liv livia liza lode loek loes lola lonneke lora lorna lot lotje louis luc lucas lucy ludo luigi luis lukas luke luna lydia lynn maaike maas mabel maddy maja malik malin mandy manu manuel
  mara marc marcin marco marga margje margo maria marie marina mario marisa marius marja marjan marjo marko marloes marlon mart marta marte martha marthe marvin mary mason matej mateo matt matthe mauro maxim maya
  mees megan mehdi mei meike melle mels menno meryl micah mick mieke mien miep mies miguel mijke mika mike mikko mila milan milo mina mira miro mirte mirthe mitch moira molly mona monica moniek moos morgan moritz
  muhammad murat myra nanda nans naomi nasir nathan naud neel neeltje neil nel nelis nella nelleke nelson nestor neva nevin nia niall nick nico niek niels nien nigel nika niko nils nina nisha noah nora norah norma
  noud nuno nynke oda odin ole oleg olek olga oliver olle oona oren orla oscar osman otis otto ove pablo paco paige pal pam paolo pascal patrice paula paulo pavel pedro peer peggy penny percy perry pete petra
  phil philip pia pien piet pieter pola poul puck quin rafa ragnar raj raja ralf ralph ramon rana randy raoul raul ravi rebecca reggie rein reina reint remco remy rena rene rens renzo reza rhys rian rica rico
  rieks riet rika rina rishi rita rob robert roberta robin rocco roel roelof roger rogier roland rolf roman romeo ron ronan ronja rory rosa rosalie rosie ross roy ruby rudi rudy rufus ruslan russ ruth ryan sabine
  sadie said salim sally salma sam samir sammy samson samuel sandra sandy sanjay santos sara sari sascha sasha saul scott sean sebas selim selma senna seth shane shari sharon shaun sheila sia sid siebe siebren
  siem sien siep sietse sietske sigrid sija silas silke silvia simon simone sina sinan sip siri sita sjaak sjors sofia sofie solveig sonia sonja sonny stacy stan steef stef stella sten steve stien stig stu
  sue suki sunil suus suze suzy svenja sybe sylvie taco tadas tamar tamara tania tanja tara tarik ted teddy teo teresa terry tessa teunis thea thelma theo theresa thom thor tia tiago tibbe tieme ties tilda tilly
  tim timon tina tine tinus titia tjalling tjerk tobey todd tom tomas tommy ton toni tony toon toos tore tove tracy trees trevor trijntje trish troy trudi trudy truus tuomas tycho tyler tyra ubbo udo ulf ulla uma
  umar uwe vadim valerie vanya vasco veerle velma vera vesna vicky victor vidar vijay viktor vince vincent viola vito vlad volker wade wally walter wanda warren wayne wendy wiebe wieke wies wil wilbur willeke
  willem willy wilma wineke winnie wobbe wolf wubbo xavi xenia yael yan yana yann yannis yara yaron yasin yasmin yde ymke yorick yosef yuri yvon yvonne zach zahra zane zara zeki zelda ziad zita zola zora zwaan`.split(/\s+/));
 return {has:w=>words.has(w)};
})();

// Names of two words as some systems and people make them up: an adjective and a thing, such
// as crooked-lantern or blauwe-stoel. An adjective in front of a word of computing says nothing.
const MadeUpPairs=(()=>{
 const english=new Set(`inner outer upper lower agile amber ancient arctic autumn azure bashful bitter blissful blooming bold brave breezy bright brisk bronze bubbly bumpy busy calm careful cheerful chilly clever cloudy coastal copper coral cosmic cosy cozy crimson crisp crooked curious curly cute dapper daring dark dawn delicate distant dizzy dreamy dry dusky dusty eager early ebony elegant emerald epic faint fair faithful fancy fearless feisty fierce flat floral fluffy flying foggy fond forest fragrant frosty frozen fuzzy gentle giant giddy glad gloomy glossy glowing golden graceful grand grumpy hairy handsome happy hardy hasty hazy hidden hollow honest humble hungry icy idle indigo iron ivory jade jazzy jolly jovial joyful keen kind lazy leafy little lively lofty lonely loud loving lucky lunar magenta marble maroon mellow merry mighty misty modest mossy muddy mustard mystic narrow neat nimble noble noisy northern oaken odd olive orange pale peaceful pearl pink plain playful plucky plush polar polished polite proud purple quaint quick quiet quirky rapid restless ripe roaring rocky rolling rosy rough royal ruby rugged rustic rusty salty sandy sapphire scarlet shaggy shady sharp shiny shy silent silky silly silver sleepy sleek slender smoky smooth snappy snowy snug soft solar sour southern sparkling speedy spicy spiky spotted sprightly spry stark starry steady steep stoic stony stormy stout striped strong sturdy subtle sunny swift tall tame tawny teal tender thirsty tidy timid tiny tranquil tropical twilight upbeat velvet verdant vibrant violet vivid wandering warm wavy weathered western whimsical whispering wild windy winter wise witty wooden woolly yellow young zany zealous zesty`.split(/\s+/)),
  dutch=new Set(`blauwe rode groene gele witte zwarte grijze bruine paarse oranje roze gouden zilveren koperen ijzeren houten stenen glazen fluwelen wollen oude jonge nieuwe kleine grote dikke dunne lange korte hoge lage brede smalle ronde platte scheve kromme rechte warme koude hete natte droge gladde ruwe zachte harde stille luide snelle trage vlugge wilde tamme rustige vrolijke boze blije dappere slimme domme stoere sterke zwakke trotse eenzame verloren vergeten vliegende dansende slapende zingende lachende gebroken gevlochten bonte vale bleke donkere lichte heldere mistige zonnige winderige besneeuwde bevroren zoete zoute zure bittere pittige frisse luie ijverige handige keurige deftige vreemde rare gekke`.split(/\s+/));
 const memory=new Map(),longest=[...english,...dutch].filter(a=>a.length>3).sort((a,b)=>b.length-a.length);
 // blauwestoel, crookedlantern: the same without a sign in between, when no dictionary knows it.
 const apart=v=>{
  if(!/^[a-z]{8,22}$/.test(v)||IC.isWord(v)||Lexicon.known(v))return null;
  const a=longest.find(a=>v.startsWith(a)&&v.length-a.length>2);return a&&(NameThemes.has(v.slice(a.length))||IC.isWord(v.slice(a.length))||Roles.fixture(v.slice(a.length)))?a+'-'+v.slice(a.length):null;
 };
 function has(v){
  let r=memory.get(v);if(r!==undefined)return r;
  const two=apart(v.replace(/\d+$/,''));if(two){r=has(two);memory.set(v,r);return r}
  const w=v.split(/[-_]|(?<=[a-z])(?=[A-Z])/),l=w.map(x=>x.replace(/\d+$/,'').toLowerCase());
  r=w.length>1&&w.length<4&&/^[A-Za-z]+(?:[-_][A-Za-z]+){0,2}\d{0,4}$/.test(v)&&(english.has(l[0])||dutch.has(l[0]))&&l.slice(1).every(x=>x.length>2&&!Terms.strong(x)&&(Roles.everyday(x)||Roles.host(x)||!Terms.weak(x)&&!Roles.technical(x)&&!Roles.thing(x)&&!Lexicon.certain(x))&&!/^(?:hour|day|week|month|year|line|page|mode|key|key|block|channel|copy|cover|edge|flag|font|form|format|frame|graph|grid|group|header|link|list|load|lock|map|mark|mask|match|order|path|point|port|post|print|range|raw|record|region|route|row|scale|script|section|side|size|sleep|step|stream|string|style|table|tape|thread|tier|time|trigger|view|watch|write|zone|dag|nacht|maand|jaar|regio|sleutel|stroom|venster)s?$/.test(x)&&!Products.known(x)&&!/(?:ing|ion|ment|ness|ity|er|or|ed)$/.test(x)||NameThemes.has(x)||x.length>2&&Roles.fixture(x));
  if(memory.size<20000)memory.set(v,r);return r;
 }
 return {has,adjective:w=>english.has(w)||dutch.has(w)};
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
 // Two or more parts that hold a given name or a family name: mila.vermond, vermond.q,
 // quirine_vermond, q.vermond.admin. An address or a file has another ending.
 const tail=/^(?:ext|extern|adm|admin|beheer|svc|priv|da|sa|test|old|tmp|temp|nl|be|van|de|der|den|ten|ter|el|al|von|di|la|le|\d+)$/;
 function personal(v){
  if(/^\p{Lu}\p{Ll}+_\p{Lu}\p{Ll}+$/u.test(v))v=v.toLowerCase();
  // A kind of account in front of a name that is no word of computing: ext.qvermond, gmsa_crm01.
  const kind=/^(?:ext|extern|inhuur|hr|ict|adm|admin|beheer|t[0-2]|usr|gmsa|bot)[._-]([a-z]{3,})\d{0,3}$/.exec(v);
  if(kind&&(/^gmsa/.test(v)||account(kind[1])||words.has(kind[1])||Lexicon.name(kind[1])||!Lexicon.known(kind[1])&&!Roles.strong(kind[1])&&!Roles.weak(kind[1])&&!Roles.seam(kind[1])))return true;
  if(!/^[a-z]+(?:[._-][a-z]+){1,4}\d{0,3}$/.test(v)||v.length<6||v.length>40)return false;
  // One letter and a word that nobody else uses: q.vermond, vermond.q, q.vermond.admin.
  const single=/^(?:[a-z][._-]([a-z]{4,})|([a-z]{4,})[._][a-z])(?:[._-](?:ext|extern|adm|admin|beheer|svc|priv|da))?\d{0,3}$/.exec(v),stem=single&&(single[1]||single[2]);
  if(stem&&!Lexicon.known(stem)&&!Roles.strong(stem)&&!Roles.weak(stem)&&!Roles.seam(stem)&&!Roles.field(stem)&&!Products.known(stem))return true;
  const parts=v.replace(/\d+$/,'').split(/[._-]/),core=parts.filter(p=>!tail.test(p)&&p.length>1);
  if(!core.length||core.length<parts.length-3||!core.some(p=>(Lexicon.name(p)||GivenNames.has(p))&&!Roles.strong(p)&&!Roles.weak(p)||words.has(p)&&!Lexicon.known(p)||account(p)))return false;
  return core.every(p=>Lexicon.name(p)||GivenNames.has(p)||words.has(p)||account(p)||!Roles.strong(p)&&!Roles.weak(p)&&!Lexicon.known(p));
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
  // A code for a fault says so: FAN-LOST-4, T-ALARM-6, ERR-SLOT-6.
  if(/^[A-Z\d-]+$/.test(t)&&/(?:^|-)(?:ERR|ERROR|FAIL|FAILED|FAULT|DOWN|STOP|JAM|LOST|ALARM|ALERT|WARN|CRIT|TIMEOUT|EMPTY|LOW|HIGH|OFFLINE|DENIED|ABORT|RESET|MAINT|STORING|FOUT|LEEG|VOL)(?:-|$)/.test(t))return null;
  // A thing in a building, a room, or the label on a machine.
  if(Roles.sited(t)||Roles.room(t))return 'host';
  if(t.length<4||t.length>40||/^[\da-f]+$/i.test(t)&&!/^(?:5CD|C02)/.test(t)||!/[A-Za-z]/.test(t))return null;
  // Device names cannot contain an underscore. Service accounts often do.
  // Industrial and building systems do: PLC_HAL7_31. So do names with an environment.
  if(/^(?:PLC|HMI|SCADA|BMS|CAM|RTU|DCS|KVM|UPS|PDU|IOT|DVR|NVR|PRT|PRN|SRV|SW|FW|AP|DC|FS)_[A-Z]+\d*(?:_\d{1,3}[A-Z]?)?$/i.test(t)&&/\d/.test(t)||Roles.environment(t))return 'host';
  // A line, a hall or a room with a number: SCAN_LINE3_42, ward9-cart2, POORT2-DELFT.
  if(room.test(t)||line.test(t)||pooled.test(t)||coded.test(t)||joinedName.test(t)&&!/(?:Error|Exception|Failed|Failure|Event|Service|Policy|Rule|Profile|Job|Task|Queue|Manager|Config|Settings|Update|Agent|Status|Type|Name|Mode|Test|Client|Handler|Factory|Request|Response|Offline|Online|Down|Alert)$/.test(t))return 'host';
  // A god, a planet or a star with a number, and site-role-number: atlas41, del-file-27.
  const themed=/^([a-z]{3,})(?:\d{1,4}|-[a-z])$/i.exec(t);if(themed&&Roles.theme(themed[1])&&!Products.certain(themed[1]))return 'host';
  const site=/^([a-z]{2,5})-([a-z]{2,5})-\d{1,3}$/i.exec(t);if(site&&inner.test(site[2])&&!Roles.thing(site[1])&&!Products.known(site[1])&&!inner.test(site[1]))return 'host';
  // A service with a number, a site or an environment in between: redis-x31, ap-z4-gast-31,
  // ldap041. And a kind of device with a hexadecimal code: plc-4c1d7e.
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
 // wms-tst-b, baan2_plc_a: a system, its environment or kind, and one letter or a number.
 const staged=/^[a-z]{2,8}\d{0,2}[-_](?:prd|prod|prod?|tst|test|acc|acpt|dev|uat|stg|hmi|plc|scada|srv|sql|web|app|db)[-_](?:[a-z]|\d{1,3}|[a-z]\d{1,2})$/;
 // B112-PC31, ZAAL3_PC_12, b112-ws4: a room or a hall with a machine in it.
 const roomed=/^[A-Z]{1,6}\d{1,4}[-_](?:PC|WS|LT|NB|TC|PRT|PRN|AP|SW|CAM|TAB|TV|HMI|KIOSK|DESK|LAPTOP|SCAN|TERM)[-_]?\d{0,3}$|^[a-z]{1,6}\d{1,4}-(?:pc|ws|lt|nb|tc|prt|prn|ap|cam|tab|tv|hmi|kiosk|desk|laptop|scan|term)\d{0,3}$/;
 // mailhost31, printserver-31, proxygw3, filesrv9.
 const combined=/^(?:web|file|print|mail|db|app|jump|proxy|vpn|backup|log|term|time|auth|dns|data|media|cache|build)(?:front|server|srv|svr|box|gw|host|gate|way|node|hub|store)-?\d{1,3}$/;
 // MBP-vermond, milas-macbook: a personal device with the name of its owner.
 const owned=/^(?:MBP|MBA|MacBook|iPad|iPhone|iMac|Surface|Pixel|Galaxy|ThinkPad)-[a-z]{3,}$|^[a-z]{3,}-(?:macbook|iphone|ipad|imac|mbp|thinkpad|surface|laptop|tablet)$/;
 // file-timeout-31 names a setting: the word in the middle is no site.
 const service=t=>served.test(t)&&!t.split('-').slice(1,-1).some(w=>/^[a-z]{4,}$/.test(w)&&(Terms.strong(w)||Terms.weak(w)||Roles.thing(w)));
 const numbered=/^(?:dns|ldap|ftp|sftp|smtp|imap|ntp|dhcp|git|db|web|mail|mx|file|proxy|vpn|nas|mongo|redis|kafka|elk|radius)\d{2,3}$/;
 // Forms that need no support from the words around them.
 const line=/^[A-Z]{2,5}_(?:(?:LINE|LIJN|HALL?|DOCK|BLDG|GEB|UNIT|ZONE|CELL?|AREA|FLOOR|VERD|ROOM)\d+(?:_\d+)?|(?:VLEUGEL|BLOK|ETAGE|HAL|HALL|DOCK|GEBOUW|ZAAL|KAMER|LIJN|LINE|LOODS|ROOM|FLOOR|WING|BLOCK|GATE|POORT|BALIE|KASSA)_\d+)$/;
 const room=/^(?:[a-z]*(?:ward|zaal|room|kamer|lokaal|hal|balie|kantoor|gebouw|ruimte|studio|office)|lok|gang|poort|etage|floor|desk|bay|dock|gate|lane|kassa|loket|receptie|reception|magazijn|werkplaats|loods|expeditie|archief|kantine|keuken|lounge|lobby|lab|labo|atelier|garage|kelder|zolder|vleugel|warehouse|store|shop|canteen|kitchen|archive|building|wing)-?[A-Z]?\d+(?:\.\d+)?-[A-Z]{2,}\d*$/i;
 const personal=/^(?:[A-Z]\p{L}+s?-(?:iPhone|iPad|MacBook|MBP|iMac|Laptop|PC)|(?:iPhone|iPad|MacBook|MBP|iMac|MAC|Laptop|LAPTOP|DESKTOP|PC)-(?:(?:van|of|von|de)-)?\p{Lu}\p{L}{2,})$/u;
 // Machines that a pool creates by itself: runner-4f1b0c. And NODE_FILE_09.
 // node-batch-2-4c1d7e-5, gke-web-1-7e4c1d-2: a pool names its machines like this.
 const pool=/^(?:node|vmss|aks|gke|eks|worker|pool|runner|instance|ip|vm)(?:-[a-z\d]+){1,3}-(?=[\da-f]*\d)[\da-f]{5,8}(?:-\d{1,3})?$/;
 // 12studio-pc3, 2oostws1: a floor or a room, a place and a kind of machine.
 const coordinate=/^\d{1,3}[a-z]{3,14}-?(?:pc|ws|tc|lt|nb|prt|prn|ap|cam|tv|kiosk|tab|laptop|desktop)\d{1,3}$/i;
 // dezq314t: country, system, service, a number and the environment.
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
