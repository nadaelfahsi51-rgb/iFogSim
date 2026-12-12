package projet.fogsec;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;

import org.cloudbus.cloudsim.Log;
import org.cloudbus.cloudsim.Pe;
import org.cloudbus.cloudsim.Storage;
import org.cloudbus.cloudsim.core.CloudSim;
import org.cloudbus.cloudsim.core.SimEvent;
import org.cloudbus.cloudsim.power.PowerHost;
import org.cloudbus.cloudsim.provisioners.RamProvisionerSimple;
import org.cloudbus.cloudsim.sdn.overbooking.BwProvisionerOverbooking;
import org.cloudbus.cloudsim.sdn.overbooking.PeProvisionerOverbooking;
import org.fog.application.AppLoop;
import org.fog.application.Application;
import org.fog.application.selectivity.FractionalSelectivity;
import org.fog.entities.Actuator;
import org.fog.entities.FogBroker;
import org.fog.entities.FogDevice;
import org.fog.entities.FogDeviceCharacteristics;
import org.fog.entities.Sensor;
import org.fog.entities.Tuple;
import org.fog.placement.Controller;
import org.fog.placement.ModuleMapping;
import org.fog.placement.ModulePlacementEdgewards;
import org.fog.policy.AppModuleAllocationPolicy;
import org.fog.scheduler.StreamOperatorScheduler;
import org.fog.utils.Config;
import org.fog.utils.FogEvents;
import org.fog.utils.FogLinearPowerModel;
import org.fog.utils.FogUtils;
import org.fog.utils.NetworkUsageMonitor;
import org.fog.utils.TimeKeeper;
import org.fog.utils.distribution.DeterministicDistribution;

/**
 * Scenario iFogSim : hopital connecte (cloud / hopital / services / wearables).
 *
 * ATTAQUES (modes)
 *   Disponibilite   : ddos, ddos_bas, low_slow, epuisement, lien, sat_cloud, rafale (faux positifs)
 *   Confidentialite : mitm, ecoute
 *   Integrite       : spoofing, falsification (alertes), falsification_ecg, rejeu, byzantine
 *   Resilience      : compromis, propagation
 *   Authentification: sybil, acces (acces non autorise)
 *
 * DEFENSES (modes)
 *   detection (seuil individuel), seuil_agrege, seuil_long, seuil_adaptatif, limitation, secours,
 *   archivage_local, aesgcm / chiffrement, tls, dtls, auth, hmac, nonce, validation, gestion_confiance,
 *   isolement, segmentation, identite_unique, certificats, rbac, confiance (placement)
 */
public class ScenarioBase {

    // ---------------- parametres generaux ----------------
    static int nbServices = 2;
    static int nbPatientsParService = 5;
    static double ecgIntervalMs = 20.0;
    static double dureeSimulationMs = 2000.0;
    static long calculDonnees = 20000L;
    static String nomScenario = "auto";
    static Set<String> modes = new LinkedHashSet<>();

    // ---------------- surcouts des defenses (a justifier par des articles) ----------------
    static double CHIFFR_SURCOUT_MI = 0.3;        // AES-GCM
    static double CHIFFR_SURCOUT_OCTETS = 0.2;
    static double TLS_SURCOUT_MI = 0.15;          // chiffrement de liaison
    static double TLS_SURCOUT_OCTETS = 0.15;
    static double DTLS_SURCOUT_MI = 0.1;          // chiffrement de liaison
    static double DTLS_SURCOUT_OCTETS = 0.1;
    static double AUTH_SURCOUT_MI = 0.15;         // auth / HMAC / certificats
    static double AUTH_SURCOUT_OCTETS = 0.1;
    static double AUTH_VERIF_MI = 200.0;
    static double NONCE_SURCOUT_MI = 0.05;
    static double IDENTITE_SURCOUT_MI = 0.05;
    static double RBAC_SURCOUT_MI = 0.03;
    static double VALIDATION_SURCOUT_MI = 0.25;   // calcul redondant pour valider les resultats

    // ---------------- attaques existantes ----------------
    static int nbAttaquants = 5;
    static double ddosIntervalMs = 1.0;
    static double fauxIntervalMs = 5.0;
    static double epuisementIntervalMs = 2.0;
    static double probPerteCompromis = 0.5;
    static double latenceLienAttaque = 50.0;
    static double latenceLienSecours = 10.0;

    // ---------------- attaques ajoutees ----------------
    static double ddosBasIntervalMs = 4.0;        // 5 flux x 50 tuples/200 ms : chacun sous le seuil
    static double lowSlowIntervalMs = 3.6;        // total ~55 tuples/200 ms : sous le seuil par type
    static double propagationDelaiMs = 500.0;
    static double probFalsification = 0.1;        // alertes modifiees
    static double probFalsificationEcg = 0.05;    // echantillons ECG modifies
    static double rejeuIntervalMs = 10.0;
    static double floodCloudIntervalMs = 1.0;
    static double floodCloudMI = 5000.0;
    static double rafaleFacteur = 1.0;
    static double probByzantin = 0.3;             // resultats faux renvoyes par un noeud byzantin
    static int seuilConfiance = 3;                // erreurs avant exclusion d'un noeud
    static double sybilIntervalMs = 5.0;
    static double accesIntervalMs = 20.0;

    // ---------------- detection ----------------
    static double detectionFenetreMs = 200.0;
    static double detectionSeuil = 60.0;
    static double detectionMI = 2.0;
    static double margeAgrege = 1.5;
    static double margeAdaptative = 2.5;
    static double fenetreLongueMs = 1000.0;       // seuil_long : detecte les attaques "low and slow"
    static double seuilLong = 120.0;

    // ---------------- modele de saturation ----------------
    static double margeSaturation = 2.0;
    static double fenetreSaturationMs = 100.0;
    static double retardMaxMs = 2000.0;

    static final Set<String> SRC_LEGITIMES = new HashSet<>(List.of("ECG", "collecte", "analyse_ecg"));

    /** Compteurs de securite agreges sur tous les noeuds (ordre = ordre des colonnes CSV). */
    static final String[] METRIQUES_SECU = {
            "donnees_lisibles", "paquets_ecoutes", "alertes_fausses", "alertes_manquees",
            "falsifications_detectees", "ecg_corrompus", "rejeux_detectes", "rejeux_acceptes",
            "resultats_faux", "byzantins_detectes", "noeuds_exclus", "sybil_acceptes", "sybil_bloques",
            "acces_accordes", "acces_refuses"
    };
    static final Set<String> DECIMALES = new HashSet<>(List.of(
            "latence_ms", "energie_J", "cout_cloud", "usage_reseau", "latence_archivage_ms", "fpr"));

    // ---------------- etat ----------------
    static List<FogDevice> fogDevices = new ArrayList<>();
    static List<Sensor> sensors = new ArrayList<>();
    static List<Sensor> capteursLegitimes = new ArrayList<>();
    static List<Actuator> actuators = new ArrayList<>();
    static List<String[]> infoCapteurs = new ArrayList<>();
    static Map<String, Long> mipsParNoeud = new HashMap<>();
    static Map<String, Double> latenceParNoeud = new HashMap<>();
    static FogDeviceSecurise cloud;
    static AppLoop boucle;
    static AppLoop boucleArchivage;
    static int userId;
    static String appId = "hopital";

    static boolean actif(String mode) {
        return modes.contains(mode);
    }

    static boolean compromisActif() {
        return actif("compromis") || actif("propagation");
    }

    /** Les communications sont chiffrees. */
        static boolean chiffre() {
        return actif("chiffrement") || actif("aesgcm") || actif("tls") || actif("dtls");
    }

    /** Les identites sont verifiees (identite unique ou certificats). */
    static boolean identiteVerifiee() {
        return actif("identite_unique") || actif("certificats");
    }

    // =====================================================================
    // main
    // =====================================================================
    public static void main(String[] args) {
        if (args.length >= 1) nbServices = Integer.parseInt(args[0]);
        if (args.length >= 2) nbPatientsParService = Integer.parseInt(args[1]);
        if (args.length >= 3) ecgIntervalMs = Double.parseDouble(args[2]);
        if (args.length >= 4) calculDonnees = Long.parseLong(args[3]);
        if (args.length >= 5) nomScenario = args[4];
        if (args.length >= 6) {
            for (String m : args[5].split(",")) {
                if (!m.trim().isEmpty()) modes.add(m.trim().toLowerCase());
            }
        }
        if (nomScenario.equals("auto")) {
            nomScenario = modes.isEmpty() ? "base" : String.join("+", modes);
        }

        try {
            Log.disable();
            Config.MAX_SIMULATION_TIME = (int) dureeSimulationMs;
            CloudSim.init(1, Calendar.getInstance(), false);
            FogBroker broker = new FogBroker("broker");
            userId = broker.getId();

            Application application = creerApplication(appId, userId);
            application.setUserId(userId);
            creerInfrastructure();

            ModuleMapping mapping = ModuleMapping.createModuleMapping();
            mapping.addModuleToDevice("stockage_dossier", actif("archivage_local") ? "hopital" : "cloud");
            if (actif("sat_cloud")) mapping.addModuleToDevice("api_cloud", "cloud");
            // "archivage_local" = traitement local Fog : l'analyse quitte aussi le cloud sature
            if (actif("confiance") || actif("archivage_local")) mapping.addModuleToDevice("analyse_ecg", "hopital");

            Controller controller = new Controller("master-controller", fogDevices, sensors, actuators);
            controller.submitApplication(application, 0,
                    new ModulePlacementEdgewards(fogDevices, capteursLegitimes, actuators, application, mapping));
            ajouterAretesAttaque(application);

            Runtime.getRuntime().addShutdownHook(new Thread() {
                public void run() {
                    ScenarioBase.exporterMesures();
                }
            });

            TimeKeeper.getInstance().setSimulationStartTime(Calendar.getInstance().getTimeInMillis());
            System.out.println("Scenario : " + nomScenario + "  modes = " + modes);
            CloudSim.startSimulation();
            CloudSim.stopSimulation();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // =====================================================================
    // infrastructure
    // =====================================================================
    private static void creerInfrastructure() {
        cloud = creerNoeud("cloud", 44800L, 40000, 100L, 10000L, 0, 0.01, 1648.0, 1332.0);
        cloud.setParentId(-1);
        if (actif("sat_cloud")) {
            cloud.tauxLegitime = nbServices * nbPatientsParService * 0.9 * 1000.0 / ecgIntervalMs;
        }
        fogDevices.add(cloud);

        // propagation : isolement stoppe tout ; segmentation protege les services mais pas l'hopital partage
        boolean contagion = actif("propagation") && !actif("isolement");
        boolean contagionServices = contagion && !actif("segmentation");

        FogDeviceSecurise hopital = creerNoeud("hopital", 20000L, 4000, 10000L, 10000L, 1, 0.0, 107.339, 83.4333);
        hopital.setParentId(cloud.getId());
        hopital.setUplinkLatency(100.0);
        hopital.contagieux = contagion;
        fogDevices.add(hopital);
        latenceParNoeud.put("hopital", 100.0);

        List<FogDeviceSecurise> wearables = new ArrayList<>();
        List<FogDeviceSecurise> services = new ArrayList<>();

        for (int s = 0; s < nbServices; s++) {
            FogDeviceSecurise service = creerNoeud("service-" + s, 10000L, 4000, 10000L, 10000L, 2, 0.0, 107.339, 83.4333);
            service.setParentId(hopital.getId());
            service.setUplinkLatency(4.0);
            latenceParNoeud.put(service.getName(), 4.0);
            service.tauxLegitime = nbPatientsParService * 0.9 * 1000.0 / ecgIntervalMs;
            if (actif("detection")) service.detection = true;
            if (actif("seuil_agrege")) service.agrege = true;
            if (actif("seuil_long")) service.longue = true;
            if (s == 0 && actif("mitm")) service.ecoute = true;
            service.contagieux = contagionServices;
            if (s == nbServices - 1 && compromisActif()) {
                service.probPerte = probPerteCompromis;
                service.compromis = true;
            }
            if (s == nbServices - 1 && actif("byzantine")) {
                service.byzantin = true;
            }
            fogDevices.add(service);
            services.add(service);

            for (int p = 0; p < nbPatientsParService; p++) {
                String id = s + "-" + p;
                FogDeviceSecurise w = creerNoeud("wearable-" + id, 1000L, 1000, 10000L, 270L, 3, 0.0, 87.53, 82.44);
                w.tauxLegitime = 1000.0 / ecgIntervalMs;
                if (actif("limitation")) w.detection = true;
                if (s == 0 && actif("ecoute")) w.ecouteRadio = true;
                w.parentByzantin = service.byzantin;

                FogDeviceSecurise parent = service;
                if (compromisActif() && actif("isolement") && s == nbServices - 1 && nbServices > 1) {
                    parent = services.get(0);
                    parent.tauxLegitime += 900.0 / ecgIntervalMs;
                }
                w.setParentId(parent.getId());

                double lat = 2.0;
                if (s == 0 && actif("lien")) lat = latenceLienAttaque;
                if (s == 0 && actif("lien") && actif("secours")) lat = latenceLienSecours;
                w.setUplinkLatency(lat);
                latenceParNoeud.put(w.getName(), lat);
                fogDevices.add(w);
                wearables.add(w);

                ajouterCapteur("capteur-ecg-" + id, "ECG", w, ecgIntervalMs);
                if (actif("rafale")) {
                    ajouterCapteur("capteur-ecg-rafale-" + id, "ECG", w, ecgIntervalMs / rafaleFacteur);
                }
                Actuator alarme = new Actuator("alarme-" + id, userId, appId, "ALARME");
                alarme.setGatewayDeviceId(w.getId());
                alarme.setLatency(1.0);
                actuators.add(alarme);
            }

            if (s == 0 && actif("ddos")) {
                for (int i = 0; i < nbAttaquants; i++) {
                    ajouterCapteur("attaquant-" + i, "FLOOD", service, ddosIntervalMs);
                }
            }
            if (s == 0 && actif("ddos_bas")) {
                for (int i = 0; i < nbAttaquants; i++) {
                    ajouterCapteur("attaquant-bas-" + i, "FLOOD_" + i, service, ddosBasIntervalMs);
                }
            }
            if (s == 0 && actif("low_slow")) {
                // un SEUL type de tuple, debit total juste sous le seuil par type
                for (int i = 0; i < nbAttaquants; i++) {
                    ajouterCapteur("lowslow-" + i, "FLOOD_LS", service, lowSlowIntervalMs * nbAttaquants);
                }
            }
            if (s == 0 && actif("sybil")) {
                // fausses identites se faisant passer pour des appareils legitimes
                for (int i = 0; i < nbAttaquants; i++) {
                    ajouterCapteur("sybil-" + i, "SYBIL", service, sybilIntervalMs);
                }
            }
        }

        if (actif("spoofing")) {
            String type = actif("auth") ? "ECG_FAUX" : "ECG";
            for (int i = 0; i < nbAttaquants; i++) {
                ajouterCapteur("faux-" + i, type, wearables.get(i % wearables.size()), fauxIntervalMs);
            }
        }
        if (actif("epuisement")) {
            for (int i = 0; i < nbAttaquants; i++) {
                ajouterCapteur("epuiseur-" + i, "FLOODW", wearables.get(0), epuisementIntervalMs);
            }
        }
        if (actif("rejeu")) {
            for (int i = 0; i < nbAttaquants; i++) {
                ajouterCapteur("rejeu-" + i, "REJEU", wearables.get(0), rejeuIntervalMs);
            }
        }
        if (actif("sat_cloud")) {
            for (int i = 0; i < nbAttaquants; i++) {
                ajouterCapteur("flood-cloud-" + i, "FLOODC", hopital, floodCloudIntervalMs);
            }
        }
        if (actif("acces")) {
            // clients non autorises qui interrogent les dossiers patients
            for (int i = 0; i < nbAttaquants; i++) {
                ajouterCapteur("intrus-" + i, "ACCES", hopital, accesIntervalMs);
            }
        }
    }

    private static void ajouterCapteur(String nom, String type, FogDevice passerelle, double intervalle) {
        Sensor s = new Sensor(nom, type, userId, appId, new DeterministicDistribution(intervalle));
        s.setGatewayDeviceId(passerelle.getId());
        s.setLatency(1.0);
        sensors.add(s);
        if (type.equals("ECG") && nom.startsWith("capteur-ecg")) {
            capteursLegitimes.add(s);
        }
        infoCapteurs.add(new String[]{nom, type, passerelle.getName(), String.valueOf(intervalle)});
    }

    private static FogDeviceSecurise creerNoeud(String nom, long mips, int ram, long bw, long uplinkBw,
                                                int niveau, double ratePerMips, double busyPower, double idlePower) {
        List<Pe> pes = new ArrayList<>();
        pes.add(new Pe(0, new PeProvisionerOverbooking((double) mips)));
        int hostId = FogUtils.generateEntityId();
        long storage = 1000000L;
        int bandwidth = 10000;
        PowerHost host = new PowerHost(hostId, new RamProvisionerSimple(ram),
                new BwProvisionerOverbooking((long) bandwidth), storage, pes,
                new StreamOperatorScheduler(pes), new FogLinearPowerModel(busyPower, idlePower));
        List<PowerHost> hosts = new ArrayList<>();
        hosts.add(host);
        FogDeviceCharacteristics carac = new FogDeviceCharacteristics("x86", "Linux", "Xen", host,
                10.0, 3.0, 0.05, 0.001, 0.0);
        FogDeviceSecurise d = null;
        try {
            d = new FogDeviceSecurise(nom, carac, new AppModuleAllocationPolicy(hosts), new LinkedList<Storage>(),
                    10.0, (double) bw, (double) uplinkBw, 0.0, ratePerMips);
        } catch (Exception e) {
            e.printStackTrace();
        }
        d.setLevel(niveau);
        d.mips = (double) mips;
        d.busyPower = busyPower;
        d.idlePower = idlePower;
        mipsParNoeud.put(nom, mips);
        return d;
    }

    // =====================================================================
    // application
    // =====================================================================
    private static Application creerApplication(String id, int user) {
        Application app = Application.createApplication(id, user);
        app.addAppModule("collecte", 10);
        app.addAppModule("analyse_ecg", 10);
        app.addAppModule("stockage_dossier", 10);
        if (actif("sat_cloud")) app.addAppModule("api_cloud", 10);

        double mi = 1.0;
        double octets = 1.0;
        if (actif("tls") || actif("dtls")) {
            mi += TLS_SURCOUT_MI;
            octets += TLS_SURCOUT_OCTETS;
        }
        if (actif("tls")) {
            mi += TLS_SURCOUT_MI;
            octets += TLS_SURCOUT_OCTETS;
        }
        if (actif("auth") || actif("hmac") || actif("certificats")) {
            mi += AUTH_SURCOUT_MI;
            octets += AUTH_SURCOUT_OCTETS;
        }
        if (actif("nonce")) mi += NONCE_SURCOUT_MI;
        if (actif("identite_unique")) mi += IDENTITE_SURCOUT_MI;
        if (actif("rbac")) mi += RBAC_SURCOUT_MI;
        // la validation des resultats double le calcul d'analyse (verification croisee)
        double miAnalyse = mi + (actif("validation") ? VALIDATION_SURCOUT_MI : 0.0);

        app.addAppEdge("ECG", "collecte", 3000.0 * mi, 500.0 * octets, "ECG", 1, 1);
        app.addAppEdge("collecte", "analyse_ecg", (double) calculDonnees * miAnalyse, 500.0 * octets, "DONNEES", 1, 3);
        app.addAppEdge("analyse_ecg", "stockage_dossier", 100.0, 1000.0 * mi, 1000.0 * octets, "RESULTAT", 1, 3);
        app.addAppEdge("analyse_ecg", "collecte", 14.0 * mi, 500.0 * octets, "ALERTE", 2, 3);
        app.addAppEdge("collecte", "ALARME", 1000.0 * mi, 500.0 * octets, "NOTIFICATION", 2, 2);
        app.addTupleMapping("collecte", "ECG", "DONNEES", new FractionalSelectivity(0.9));
        app.addTupleMapping("analyse_ecg", "DONNEES", "ALERTE", new FractionalSelectivity(1.0));
        app.addTupleMapping("collecte", "ALERTE", "NOTIFICATION", new FractionalSelectivity(1.0));

        boucle = new AppLoop(new ArrayList<String>() {{
            add("ECG");
            add("collecte");
            add("analyse_ecg");
            add("collecte");
            add("ALARME");
        }});
        boucleArchivage = new AppLoop(new ArrayList<String>() {{
            add("analyse_ecg");
            add("stockage_dossier");
        }});
        List<AppLoop> loops = new ArrayList<>();
        loops.add(boucle);
        loops.add(boucleArchivage);
        app.setLoops(loops);
        return app;
    }

    private static void ajouterAretesAttaque(Application app) {
        if (actif("ddos")) {
            app.addAppEdge("FLOOD", "analyse_ecg", (double) calculDonnees, 500.0, "FLOOD", 1, 1);
        }
        if (actif("ddos_bas")) {
            for (int i = 0; i < nbAttaquants; i++) {
                app.addAppEdge("FLOOD_" + i, "analyse_ecg", (double) calculDonnees, 500.0, "FLOOD_" + i, 1, 1);
            }
        }
        if (actif("low_slow")) {
            app.addAppEdge("FLOOD_LS", "analyse_ecg", (double) calculDonnees, 500.0, "FLOOD_LS", 1, 1);
        }
        if (actif("epuisement")) {
            app.addAppEdge("FLOODW", "collecte", 3000.0, 500.0, "FLOODW", 1, 1);
        }
        if (actif("spoofing") && actif("auth")) {
            app.addAppEdge("ECG_FAUX", "collecte", AUTH_VERIF_MI, 500.0, "ECG_FAUX", 1, 1);
        }
        if (actif("rejeu")) {
            app.addAppEdge("REJEU", "collecte", 3000.0, 500.0, "REJEU", 1, 1);
        }
        if (actif("sat_cloud")) {
            app.addAppEdge("FLOODC", "api_cloud", floodCloudMI, 500.0, "FLOODC", 1, 1);
        }
        if (actif("sybil")) {
            app.addAppEdge("SYBIL", "analyse_ecg", (double) calculDonnees, 500.0, "SYBIL", 1, 1);
        }
        if (actif("acces")) {
            app.addAppEdge("ACCES", "stockage_dossier", 1000.0, 500.0, "ACCES", 1, 1);
        }
    }

    // =====================================================================
    // export des mesures
    // =====================================================================
    private static void exporterMesures() {
        try {
            Double lat = TimeKeeper.getInstance().getLoopIdToCurrentAverage().get(boucle.getLoopId());
            double latence = lat == null ? -1.0 : lat;
            Double latA = TimeKeeper.getInstance().getLoopIdToCurrentAverage().get(boucleArchivage.getLoopId());
            double latenceArchivage = latA == null ? -1.0 : latA;

            double energie = 0.0;
            double energieDetection = 0.0;
            int bloques = 0, perdus = 0, inspectes = 0, retardes = 0, compromis = 0;
            int legitInspectes = 0, legitBloques = 0;
            Map<String, Integer> secu = new LinkedHashMap<>();
            for (String k : METRIQUES_SECU) secu.put(k, 0);

            for (FogDevice d : fogDevices) {
                energie += d.getEnergyConsumption();
                if (d instanceof FogDeviceSecurise s) {
                    energieDetection += s.energieDetection();
                    bloques += s.tuplesBloques;
                    perdus += s.tuplesPerdus;
                    inspectes += s.tuplesInspectes;
                    retardes += s.tuplesRetardes;
                    legitInspectes += s.legitInspectes;
                    legitBloques += s.legitBloques;
                    if (s.compromis) compromis++;
                    for (String k : METRIQUES_SECU) secu.merge(k, s.cnt.getOrDefault(k, 0), Integer::sum);
                }
            }
            energie += energieDetection;
            double coutCloud = cloud.getTotalCost();
            double usageReseau = NetworkUsageMonitor.getNetworkUsage() / (double) Config.MAX_SIMULATION_TIME;
            double fpr = legitInspectes > 0 ? (double) legitBloques / legitInspectes : 0.0;

            // toutes les mesures, dans l'ordre des colonnes du CSV
            Map<String, Double> m = new LinkedHashMap<>();
            m.put("latence_ms", latence);
            m.put("energie_J", energie);
            m.put("cout_cloud", coutCloud);
            m.put("usage_reseau", usageReseau);
            m.put("tuples_bloques", (double) bloques);
            m.put("tuples_perdus", (double) perdus);
            m.put("tuples_inspectes", (double) inspectes);
            m.put("tuples_retardes", (double) retardes);
            m.put("noeuds_compromis", (double) compromis);
            for (String k : METRIQUES_SECU) m.put(k, (double) secu.get(k));
            m.put("latence_archivage_ms", latenceArchivage);
            m.put("fpr", fpr);

            File dossier = new File("resultats");
            dossier.mkdirs();
            File csv = new File(dossier, "resultats.csv");
            boolean nouveau = !csv.exists();
            PrintWriter pw = new PrintWriter(new FileWriter(csv, true));
            if (nouveau) {
                pw.println("scenario;modes;patients;ecg_ms;calcul_donnees_MI;" + String.join(";", m.keySet()));
            }
            StringBuilder ligne = new StringBuilder(String.format(Locale.FRANCE, "%s;%s;%d;%.1f;%d",
                    nomScenario, String.join("+", modes), nbServices * nbPatientsParService,
                    ecgIntervalMs, calculDonnees));
            for (Map.Entry<String, Double> e : m.entrySet()) {
                ligne.append(";").append(formater(Locale.FRANCE, e.getKey(), e.getValue()));
            }
            pw.println(ligne);
            pw.close();

            ecrireTopologie(new File(dossier, "topologie_" + nomScenario + ".json"), m);

            // lignes historiques (le serveur Node les lit)
            System.out.println("===== MESURES [" + nomScenario + "] =====");
            System.out.println("Latence moyenne de la boucle (ms) : " + latence);
            System.out.println("Energie totale (J)                : " + energie);
            System.out.println("Cout cloud                        : " + coutCloud);
            System.out.println("Usage reseau                      : " + usageReseau);
            System.out.println("Tuples bloques / perdus / retardes : " + bloques + " / " + perdus + " / " + retardes);
            // nouvelles mesures : une ligne "nom : valeur" chacune
            for (Map.Entry<String, Double> e : m.entrySet()) {
                if (e.getKey().equals("latence_ms") || e.getKey().equals("energie_J")
                        || e.getKey().equals("cout_cloud") || e.getKey().equals("usage_reseau")
                        || e.getKey().startsWith("tuples_")) continue;
                System.out.println(String.format("%-34s: %s", e.getKey(), formater(Locale.US, e.getKey(), e.getValue())));
            }
            System.out.println("Ligne ajoutee dans " + csv.getAbsolutePath());
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static String formater(Locale loc, String cle, double v) {
        if (cle.equals("fpr")) return String.format(loc, "%.4f", v);
        if (DECIMALES.contains(cle)) return String.format(loc, "%.2f", v);
        return String.format(loc, "%d", (long) v);
    }

    private static void ecrireTopologie(File f, Map<String, Double> mesures) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"scenario\": \"").append(nomScenario).append("\",\n");
        sb.append("  \"modes\": [");
        int k = 0;
        for (String mode : modes) {
            sb.append(k++ > 0 ? ", " : "").append("\"").append(mode).append("\"");
        }
        sb.append("],\n  \"mesures\": {");
        int j = 0;
        for (Map.Entry<String, Double> e : mesures.entrySet()) {
            sb.append(j++ > 0 ? ", " : "").append("\"").append(e.getKey()).append("\": ")
                    .append(formater(Locale.US, e.getKey(), e.getValue()));
        }
        sb.append("},\n");

        Map<Integer, String> noms = new HashMap<>();
        for (FogDevice d : fogDevices) noms.put(d.getId(), d.getName());

        sb.append("  \"appareils\": [\n");
        for (int i = 0; i < fogDevices.size(); i++) {
            FogDevice d = fogDevices.get(i);
            List<String> modulesPlaces = new ArrayList<>();
            String parent = noms.containsKey(d.getParentId()) ? noms.get(d.getParentId()) : null;
            int bl = 0, pe = 0, re = 0;
            boolean comp = false, byz = false;
            if (d instanceof FogDeviceSecurise s) {
                modulesPlaces = s.modulesPlaces();
                bl = s.tuplesBloques;
                pe = s.tuplesPerdus;
                re = s.tuplesRecus;
                comp = s.compromis;
                byz = s.byzantin;
            }
            sb.append(String.format(Locale.US,
                    "    {\"nom\": \"%s\", \"niveau\": %d, \"mips\": %d, \"parent\": %s, \"latence_lien_ms\": %.1f, "
                            + "\"energie_J\": %.2f, \"modules\": %s, \"tuples_recus\": %d, \"tuples_bloques\": %d, "
                            + "\"tuples_perdus\": %d, \"compromis\": %b, \"byzantin\": %b}%s\n",
                    d.getName(), d.getLevel(), mipsParNoeud.get(d.getName()),
                    parent == null ? "null" : "\"" + parent + "\"",
                    latenceParNoeud.containsKey(d.getName()) ? latenceParNoeud.get(d.getName()) : 0.0,
                    d.getEnergyConsumption(), json(modulesPlaces), re, bl, pe, comp, byz,
                    i < fogDevices.size() - 1 ? "," : ""));
        }
        sb.append("  ],\n  \"capteurs\": [\n");
        for (int i = 0; i < infoCapteurs.size(); i++) {
            String[] c = infoCapteurs.get(i);
            boolean malveillant = !c[1].equals("ECG");
            sb.append(String.format(Locale.US,
                    "    {\"nom\": \"%s\", \"type\": \"%s\", \"appareil\": \"%s\", \"intervalle_ms\": %s, \"malveillant\": %b}%s\n",
                    c[0], c[1], c[2], c[3], malveillant, i < infoCapteurs.size() - 1 ? "," : ""));
        }
        sb.append("  ]\n}\n");
        PrintWriter pw = new PrintWriter(new FileWriter(f));
        pw.print(sb);
        pw.close();
    }

    private static String json(List<String> l) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < l.size(); i++) {
            sb.append(i > 0 ? ", " : "").append("\"").append(l.get(i)).append("\"");
        }
        return sb.append("]").toString();
    }

    // =====================================================================
    // noeud fog avec comportements de securite
    // =====================================================================
    static class FogDeviceSecurise extends FogDevice {
        // ---- configuration du noeud
        double probPerte = 0.0;
        boolean detection = false;      // seuil individuel (par type de tuple)
        boolean agrege = false;         // seuil agrege (tous types confondus)
        boolean longue = false;         // seuil sur fenetre longue (low and slow)
        boolean ecoute = false;         // noeud espionne (MITM)
        boolean ecouteRadio = false;    // lien radio ecoute (sniffing)
        boolean compromis = false;
        boolean contagieux = false;     // sera compromis par propagation
        boolean byzantin = false;       // renvoie parfois des resultats faux
        boolean parentByzantin = false; // (wearable) son service est byzantin
        double mips;
        double busyPower;
        double idlePower;
        double tauxLegitime = 0.0;

        // ---- compteurs generaux
        int tuplesRecus = 0;
        int tuplesPerdus = 0;
        int tuplesBloques = 0;
        int tuplesInspectes = 0;
        int tuplesRetardes = 0;
        int legitInspectes = 0;
        int legitBloques = 0;
        /** compteurs de securite (cles = METRIQUES_SECU) */
        final Map<String, Integer> cnt = new HashMap<>();

        // ---- etat interne
        private final ArrayDeque<Double> arrivees = new ArrayDeque<>();
        private final Set<Integer> retardes = new HashSet<>();
        private final Random hasard = new Random(42L);
        private final Random hasardF = new Random(7L);
        private final Random hasardB = new Random(13L);
        private final Map<String, Integer> compteurs = new HashMap<>();
        private final Set<String> bannis = new HashSet<>();
        private double debutFenetre = 0.0;
        private final Map<String, Integer> compteursAgr = new HashMap<>();
        private final Set<String> bannisAgr = new HashSet<>();
        private double debutAgr = 0.0;
        private final Map<String, Integer> compteursLong = new HashMap<>();
        private final Set<String> bannisLong = new HashSet<>();
        private double debutLong = 0.0;
        private int erreursParent = 0;
        private boolean parentExclu = false;

        FogDeviceSecurise(String nom, FogDeviceCharacteristics c, AppModuleAllocationPolicy p, List<Storage> st,
                          double schedulingInterval, double uplinkBandwidth, double downlinkBandwidth,
                          double uplinkLatency, double ratePerMips) throws Exception {
            super(nom, c, p, st, schedulingInterval, uplinkBandwidth, downlinkBandwidth, uplinkLatency, ratePerMips);
        }

        private void inc(String cle) {
            cnt.merge(cle, 1, Integer::sum);
        }

        private void rejeter(SimEvent ev) {
            send(ev.getSource(), CloudSim.getMinTimeBetweenEvents(), FogEvents.TUPLE_ACK);
        }

        /** Rejette le tuple et le compte comme bloque. Retourne toujours true. */
        private boolean bloquer(SimEvent ev) {
            tuplesBloques++;
            rejeter(ev);
            return true;
        }

        @Override
        protected void processTupleArrival(SimEvent ev) {
            Tuple t = (Tuple) ev.getData();

            // tuple retarde par la saturation : traite tel quel a sa nouvelle arrivee
            if (retardes.remove(t.getCloudletId())) {
                super.processTupleArrival(ev);
                return;
            }
            if (t.getDirection() != 3) {
                tuplesRecus++;
                if (securite(ev, t)) return;
            }
            if (saturation(ev, t)) return;
            super.processTupleArrival(ev);
        }

        /** Applique attaques et defenses. Retourne true si le tuple est consomme (bloque, perdu, falsifie...). */
        private boolean securite(SimEvent ev, Tuple t) {
            String type = t.getTupleType();
            String src = t.getSrcModuleName();
            int dir = t.getDirection();
            int niveau = getLevel();
            double now = CloudSim.clock();

            // ---------- Resilience : propagation laterale ----------
            if (contagieux && !compromis && now >= propagationDelaiMs) {
                compromis = true;
                probPerte = probPerteCompromis;
            }

            // ---------- Confidentialite : MITM (noeud) et ecoute (lien radio) ----------
            if (!chiffre()) {
                if (ecoute && ("DONNEES".equals(type) || "ALERTE".equals(type))) inc("donnees_lisibles");
                if (ecouteRadio && ("ECG".equals(type) || "ALERTE".equals(type))) inc("paquets_ecoutes");
            }

            // ---------- Authentification : Sybil (fausses identites, 1er noeud = service) ----------
            if ("SYBIL".equals(type) && niveau == 2) {
                if (identiteVerifiee()) {
                    inc("sybil_bloques");
                    tuplesInspectes++;
                    return bloquer(ev);
                }
                inc("sybil_acceptes");
            }

            // ---------- Authentification : acces non autorise aux dossiers (1er noeud = hopital) ----------
            if ("ACCES".equals(type) && niveau == 1) {
                if (actif("rbac")) {
                    inc("acces_refuses");
                    tuplesInspectes++;
                    return bloquer(ev);
                }
                inc("acces_accordes");
            }

            // ---------- Integrite : rejeu ----------
            if ("REJEU".equals(type) && niveau == 3) {
                if (actif("nonce")) {
                    inc("rejeux_detectes");
                    tuplesInspectes++;
                    return bloquer(ev);
                }
                inc("rejeux_acceptes");
            }

            // ---------- Integrite : falsification des alertes (vers le wearable) ----------
            if (niveau == 3 && "ALERTE".equals(type) && actif("falsification")
                    && hasardF.nextDouble() < probFalsification) {
                if (actif("hmac")) {
                    inc("falsifications_detectees");
                    tuplesInspectes++;
                    return bloquer(ev);
                }
                if (hasardF.nextBoolean()) {
                    inc("alertes_fausses");         // fausse alerte acceptee
                } else {
                    inc("alertes_manquees");        // alerte supprimee
                    rejeter(ev);
                    return true;
                }
            }

            // ---------- Integrite : falsification des echantillons ECG ----------
            if (niveau == 3 && "ECG".equals(type) && actif("falsification_ecg")
                    && hasardF.nextDouble() < probFalsificationEcg) {
                if (actif("hmac")) {
                    inc("falsifications_detectees");
                    tuplesInspectes++;
                    return bloquer(ev);
                }
                inc("ecg_corrompus");
            }

            // ---------- Integrite : noeud byzantin (resultats faux sur ses alertes) ----------
            if (niveau == 3 && parentByzantin && "ALERTE".equals(type) && !parentExclu
                    && hasardB.nextDouble() < probByzantin) {
                if (actif("validation")) {
                    inc("byzantins_detectes");      // verification croisee : resultat faux rejete
                    tuplesInspectes++;
                    return bloquer(ev);
                }
                inc("resultats_faux");
                if (actif("gestion_confiance") && ++erreursParent >= seuilConfiance) {
                    parentExclu = true;             // score de confiance trop bas : on bascule sur un chemin fiable
                    inc("noeuds_exclus");
                }
            }

            // ---------- Disponibilite : seuil individuel (par type de tuple) ----------
            if (detection && dir == 1 && t.getDestModuleName() != null) {
                tuplesInspectes++;
                boolean legit = SRC_LEGITIMES.contains(src);
                if (legit) legitInspectes++;
                if (now - debutFenetre >= detectionFenetreMs) {
                    compteurs.clear();
                    debutFenetre = now;
                }
                if (bannis.contains(src)) {
                    if (legit) legitBloques++;
                    return bloquer(ev);
                }
                int c = compteurs.merge(src, 1, Integer::sum);
                double seuil = "collecte".equals(src) ? detectionSeuil * nbPatientsParService : detectionSeuil;
                if (actif("seuil_adaptatif")) {
                    seuil = Math.max(seuil, margeAdaptative * tauxLegitime * detectionFenetreMs / 1000.0);
                }
                if (c > seuil) {
                    bannis.add(src);
                    if (legit) legitBloques++;
                    return bloquer(ev);
                }
            }

            // ---------- Disponibilite : seuil agrege (debit total, tous types) ----------
            if (agrege && dir == 1 && t.getDestModuleName() != null) {
                tuplesInspectes++;
                if (now - debutAgr >= detectionFenetreMs) {
                    compteursAgr.clear();
                    debutAgr = now;
                }
                if (bannisAgr.contains(src)) return bloquer(ev);
                compteursAgr.merge(src, 1, Integer::sum);
                int total = 0;
                for (int v : compteursAgr.values()) total += v;
                double seuilAgr = Math.max(detectionSeuil, margeAgrege * tauxLegitime * detectionFenetreMs / 1000.0);
                if (total > seuilAgr && !SRC_LEGITIMES.contains(src)) {
                    bannisAgr.add(src);
                    return bloquer(ev);
                }
            }

            // ---------- Disponibilite : seuil sur fenetre longue (low and slow) ----------
            if (longue && dir == 1 && t.getDestModuleName() != null && !SRC_LEGITIMES.contains(src)) {
                tuplesInspectes++;
                if (now - debutLong >= fenetreLongueMs) {
                    compteursLong.clear();
                    debutLong = now;
                }
                if (bannisLong.contains(src)) return bloquer(ev);
                int c = compteursLong.merge(src, 1, Integer::sum);
                if (c > seuilLong) {
                    bannisLong.add(src);
                    return bloquer(ev);
                }
            }

            // ---------- Resilience : noeud compromis (perte aleatoire) ----------
            if (probPerte > 0.0 && hasard.nextDouble() < probPerte) {
                tuplesPerdus++;
                rejeter(ev);
                return true;
            }
            return false;
        }

        /** Modele de saturation (file d'attente). Retourne true si le tuple est retarde. */
        private boolean saturation(SimEvent ev, Tuple t) {
            if (tauxLegitime > 0.0 && t.getDirection() == 1 && !"ECG_FAUX".equals(t.getTupleType())
                    && appToModulesMap.containsKey(t.getAppId())
                    && appToModulesMap.get(t.getAppId()).contains(t.getDestModuleName())) {
                double now = CloudSim.clock();
                arrivees.addLast(now);
                while (!arrivees.isEmpty() && now - arrivees.peekFirst() > fenetreSaturationMs) {
                    arrivees.removeFirst();
                }
                double capacite = Math.max(3.0, margeSaturation * tauxLegitime * fenetreSaturationMs / 1000.0);
                int n = arrivees.size();
                if (n > capacite) {
                    double retard = Math.min(retardMaxMs, (n - capacite) / capacite * fenetreSaturationMs);
                    retardes.add(t.getCloudletId());
                    tuplesRetardes++;
                    send(getId(), retard, FogEvents.TUPLE_ARRIVAL, t);
                    return true;
                }
            }
            return false;
        }

        List<String> modulesPlaces() {
            List<String> res = new ArrayList<>();
            for (List<String> l : appToModulesMap.values()) res.addAll(l);
            return res;
        }

        double energieDetection() {
            return (double) tuplesInspectes * detectionMI / mips * 1000.0 * (busyPower - idlePower);
        }
    }
}