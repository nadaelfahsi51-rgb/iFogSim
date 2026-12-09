package projet.fogsec;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.*;

import org.cloudbus.cloudsim.Host;
import org.cloudbus.cloudsim.Log;
import org.cloudbus.cloudsim.Pe;
import org.cloudbus.cloudsim.Storage;
import org.cloudbus.cloudsim.core.CloudSim;
import org.cloudbus.cloudsim.core.SimEvent;
import org.cloudbus.cloudsim.power.PowerHost;
import org.cloudbus.cloudsim.provisioners.RamProvisionerSimple;
import org.cloudbus.cloudsim.sdn.overbooking.BwProvisionerOverbooking;
import org.cloudbus.cloudsim.sdn.overbooking.PeProvisionerOverbooking;
import org.fog.application.AppEdge;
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
 * Scenario hopital connecte, avec modes de securite et d'attaque.
 *
 * Arguments (tous facultatifs, dans cet ordre) :
 *   nbServices nbPatientsParService ecgIntervalMs calculDonnees nomScenario modes
 *
 * "modes" = liste separee par des virgules, parmi :
 *   defenses : chiffrement, auth, confiance, detection, secours, limitation, isolement
 *   attaques : ddos, compromis, spoofing, lien, epuisement
 * Defense associee a chaque attaque :
 *   ddos -> detection | spoofing -> auth | lien -> secours (avec lien)
 *   epuisement -> limitation | compromis -> isolement (avec compromis)
 * Exemple : 2 5 5 20000 ddos_detection ddos,detection
 * nomScenario = "auto" -> nom construit a partir des modes ("base" si aucun mode).
 */
public class ScenarioBase {

    // ---- Parametres de la simulation ----
    static int nbServices = 2;
    static int nbPatientsParService = 5;
    static double ecgIntervalMs = 20;
    static double dureeSimulationMs = 2000;
    static long calculDonnees = 20000;
    static String nomScenario = "auto";
    static Set<String> modes = new LinkedHashSet<String>();

    // ---- Hypotheses de securite (A JUSTIFIER DANS LE RAPPORT, iFogSim ne les fournit pas) ----
    static double CHIFFR_SURCOUT_MI = 0.30;      // +30 % de calcul par tuple chiffre
    static double CHIFFR_SURCOUT_OCTETS = 0.20;  // +20 % d'octets (IV, padding, tag)
    static double AUTH_SURCOUT_MI = 0.15;        // +15 % de calcul (signature / verification)
    static double AUTH_SURCOUT_OCTETS = 0.10;    // +10 % d'octets (signature)
    static double AUTH_VERIF_MI = 200;           // cout de rejet d'un tuple non authentifie

    // ---- Parametres des attaques ----
    static int nbAttaquants = 5;                 // ddos, spoofing, epuisement
    static double ddosIntervalMs = 1;            // un tuple malveillant toutes les 1 ms
    static double fauxIntervalMs = 5;            // faux capteurs (spoofing)
    static double epuisementIntervalMs = 2;      // flood sur un wearable
    static double probPerteCompromis = 0.5;      // un noeud compromis perd 50 % des tuples
    static double latenceLienAttaque = 50;       // ms, lien wearable->passerelle degrade (attaque "lien")
    static double latenceLienSecours = 10;       // ms, lien de secours (defense "secours")

    // ---- Parametres de la detection par seuil ----
    static double detectionFenetreMs = 200;
    static double detectionSeuil = 60;           // tuples / fenetre / appareil source
    static double detectionMI = 2;               // cout d'inspection d'un tuple

    // ---- Modele de saturation (iFogSim ne gere pas de file d'attente : on l'ajoute) ----
    // Un noeud qui recoit plus de tuples que margeSaturation x son trafic legitime les traite avec retard.
    static double margeSaturation = 2.0;
    static double fenetreSaturationMs = 100;
    static double retardMaxMs = 2000;

    // ---- Elements de la simulation ----
    static List<FogDevice> fogDevices = new ArrayList<FogDevice>();
    static List<Sensor> sensors = new ArrayList<Sensor>();
    static List<Sensor> capteursLegitimes = new ArrayList<Sensor>();   // utilises pour le placement
    static List<Actuator> actuators = new ArrayList<Actuator>();
    static List<String[]> infoCapteurs = new ArrayList<String[]>();
    static Map<String, Long> mipsParNoeud = new HashMap<String, Long>();
    static Map<String, Double> latenceParNoeud = new HashMap<String, Double>();
    static FogDevice cloud;
    static AppLoop boucle;
    static int userId;
    static String appId = "hopital";

    static boolean actif(String mode) { return modes.contains(mode); }

    public static void main(String[] args) {
        if (args.length >= 1) nbServices = Integer.parseInt(args[0]);
        if (args.length >= 2) nbPatientsParService = Integer.parseInt(args[1]);
        if (args.length >= 3) ecgIntervalMs = Double.parseDouble(args[2]);
        if (args.length >= 4) calculDonnees = Long.parseLong(args[3]);
        if (args.length >= 5) nomScenario = args[4];
        if (args.length >= 6) {
            for (String m : args[5].split(",")) if (!m.trim().isEmpty()) modes.add(m.trim().toLowerCase());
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

            ModuleMapping moduleMapping = ModuleMapping.createModuleMapping();
            moduleMapping.addModuleToDevice("stockage_dossier", "cloud");
            if (actif("confiance")) {
                // placement de confiance : l'analyse ne tourne plus sur les passerelles (non fiables)
                moduleMapping.addModuleToDevice("analyse_ecg", "hopital");
            }

            Controller controller = new Controller("master-controller", fogDevices, sensors, actuators);
            // Le placement est calcule sur le trafic LEGITIME : une attaque ne doit pas deplacer les modules
            controller.submitApplication(application, 0,
                    new ModulePlacementEdgewards(fogDevices, capteursLegitimes, actuators, application, moduleMapping));
            ajouterAretesAttaque(application);

            // iFogSim appelle System.exit(0) a la fin : on exporte juste avant l'arret
            Runtime.getRuntime().addShutdownHook(new Thread() {
                public void run() {
                    exporterMesures();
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

    // ------------------------------------------------------------------
    // Noeud fog avec comportements de securite (perte, detection)
    // ------------------------------------------------------------------
    static class FogDeviceSecurise extends FogDevice {
        double probPerte = 0;
        boolean detection = false;
        double mips, busyPower, idlePower;
        double tauxLegitime = 0;   // tuples/s attendus en fonctionnement normal (0 = pas de saturation)
        int tuplesRecus = 0, tuplesPerdus = 0, tuplesBloques = 0, tuplesInspectes = 0, tuplesRetardes = 0;
        private final ArrayDeque<Double> arrivees = new ArrayDeque<Double>();
        private final Set<Integer> retardes = new HashSet<Integer>();
        private final Random hasard = new Random(42);
        private final Map<String, Integer> compteurs = new HashMap<String, Integer>();
        private final Set<String> bannis = new HashSet<String>();
        private double debutFenetre = 0;

        FogDeviceSecurise(String name, FogDeviceCharacteristics c, AppModuleAllocationPolicy p,
                          List<Storage> s, double sched, double up, double down, double lat, double rate)
                throws Exception {
            super(name, c, p, s, sched, up, down, lat, rate);
        }

        @Override
        protected void processTupleArrival(SimEvent ev) {
            Tuple t = (Tuple) ev.getData();
            // tuple deja retarde par la saturation : il revient, on le traite normalement
            if (retardes.remove(t.getCloudletId())) {
                super.processTupleArrival(ev);
                return;
            }
            if (t.getDirection() != Tuple.ACTUATOR) {
                tuplesRecus++;
                if (detection && t.getDirection() == Tuple.UP && t.getDestModuleName() != null) {
                    tuplesInspectes++;
                    // iFogSim ne retient pas l'appareil emetteur : on identifie la source par son nom
                    String cle = t.getSrcModuleName();
                    double maintenant = CloudSim.clock();
                    if (maintenant - debutFenetre >= detectionFenetreMs) {
                        compteurs.clear();
                        debutFenetre = maintenant;
                    }
                    if (bannis.contains(cle)) { rejeter(ev); tuplesBloques++; return; }
                    int c = compteurs.merge(cle, 1, Integer::sum);
                    // les wearables d'une passerelle partagent le nom "collecte" : seuil agrege
                    double seuil = cle.equals("collecte") ? detectionSeuil * nbPatientsParService : detectionSeuil;
                    if (c > seuil) { bannis.add(cle); tuplesBloques++; rejeter(ev); return; }
                }
                if (probPerte > 0 && hasard.nextDouble() < probPerte) {
                    tuplesPerdus++;
                    rejeter(ev);
                    return;
                }
            }
            if (tauxLegitime > 0 && t.getDirection() == Tuple.UP && !"ECG_FAUX".equals(t.getTupleType())
                    && appToModulesMap.containsKey(t.getAppId())
                    && appToModulesMap.get(t.getAppId()).contains(t.getDestModuleName())) {
                double maintenant = CloudSim.clock();
                arrivees.addLast(maintenant);
                while (!arrivees.isEmpty() && maintenant - arrivees.peekFirst() > fenetreSaturationMs)
                    arrivees.removeFirst();
                double capacite = Math.max(3, margeSaturation * tauxLegitime * fenetreSaturationMs / 1000.0);
                int n = arrivees.size();
                if (n > capacite) {
                    double retard = Math.min(retardMaxMs, (n - capacite) / capacite * fenetreSaturationMs);
                    retardes.add(t.getCloudletId());
                    tuplesRetardes++;
                    send(getId(), retard, FogEvents.TUPLE_ARRIVAL, t);
                    return;
                }
            }
            super.processTupleArrival(ev);
        }

        private void rejeter(SimEvent ev) {
            // accuse de reception pour liberer le lien, mais le tuple est abandonne
            send(ev.getSource(), CloudSim.getMinTimeBetweenEvents(), FogEvents.TUPLE_ACK);
        }

        List<String> modulesPlaces() {
            List<String> l = new ArrayList<String>();
            for (List<String> v : appToModulesMap.values()) l.addAll(v);
            return l;
        }

        /** Energie de la detection, estimee hors simulateur (meme unite que iFogSim : W x ms). */
        double energieDetection() {
            return tuplesInspectes * detectionMI / mips * 1000.0 * (busyPower - idlePower);
        }
    }

    // ------------------------------------------------------------------
    // Infrastructure : cloud -> hopital -> passerelles -> wearables (+ attaquants)
    // ------------------------------------------------------------------
    private static void creerInfrastructure() {
        cloud = creerNoeud("cloud", 44800, 40000, 100, 10000, 0, 0.01, 16 * 103, 16 * 83.25);
        cloud.setParentId(-1);
        fogDevices.add(cloud);

        FogDeviceSecurise hopital = creerNoeud("hopital", 20000, 4000, 10000, 10000, 1, 0.0, 107.339, 83.4333);
        hopital.setParentId(cloud.getId());
        hopital.setUplinkLatency(100);
        fogDevices.add(hopital);
        latenceParNoeud.put("hopital", 100.0);

        List<FogDeviceSecurise> wearables = new ArrayList<FogDeviceSecurise>();
        List<FogDeviceSecurise> passerelles = new ArrayList<FogDeviceSecurise>();

        for (int s = 0; s < nbServices; s++) {
            FogDeviceSecurise passerelle = creerNoeud("service-" + s, 10000, 4000, 10000, 10000, 2, 0.0, 107.339, 83.4333);
            passerelle.setParentId(hopital.getId());
            passerelle.setUplinkLatency(4);
            latenceParNoeud.put(passerelle.getName(), 4.0);
            passerelle.tauxLegitime = nbPatientsParService * 0.9 * 1000.0 / ecgIntervalMs;
            if (actif("detection")) passerelle.detection = true;
            if (s == nbServices - 1 && actif("compromis")) passerelle.probPerte = probPerteCompromis;
            fogDevices.add(passerelle);
            passerelles.add(passerelle);

            for (int p = 0; p < nbPatientsParService; p++) {
                String suffixe = s + "-" + p;
                FogDeviceSecurise wearable = creerNoeud("wearable-" + suffixe, 1000, 1000, 10000, 270, 3, 0.0, 87.53, 82.44);
                wearable.tauxLegitime = 1000.0 / ecgIntervalMs;
                // limitation : le wearable bannit une source qui l'inonde de requetes
                if (actif("limitation")) wearable.detection = true;
                // isolement : les wearables de la passerelle compromise basculent sur la passerelle 0
                FogDeviceSecurise parent = passerelle;
                if (actif("compromis") && actif("isolement") && s == nbServices - 1 && nbServices > 1) {
                    parent = passerelles.get(0);
                    parent.tauxLegitime += 0.9 * 1000.0 / ecgIntervalMs;
                }
                wearable.setParentId(parent.getId());
                // attaque "lien" : le lien wearable -> passerelle du service 0 est degrade ;
                // defense "secours" : un lien de secours limite la degradation
                double latLien = 2;
                if (s == 0 && actif("lien")) latLien = latenceLienAttaque;
                if (s == 0 && actif("lien") && actif("secours")) latLien = latenceLienSecours;
                wearable.setUplinkLatency(latLien);
                latenceParNoeud.put(wearable.getName(), latLien);
                fogDevices.add(wearable);
                wearables.add(wearable);

                ajouterCapteur("capteur-ecg-" + suffixe, "ECG", wearable, ecgIntervalMs);

                Actuator alarme = new Actuator("alarme-" + suffixe, userId, appId, "ALARME");
                alarme.setGatewayDeviceId(wearable.getId());
                alarme.setLatency(1.0);
                actuators.add(alarme);
            }

            // DDoS : des capteurs malveillants branches directement sur la passerelle 0
            if (s == 0 && actif("ddos")) {
                for (int a = 0; a < nbAttaquants; a++)
                    ajouterCapteur("attaquant-" + a, "FLOOD", passerelle, ddosIntervalMs);
            }
        }

        // Spoofing : de faux capteurs ECG repartis sur les wearables
        if (actif("spoofing")) {
            String type = actif("auth") ? "ECG_FAUX" : "ECG";
            for (int a = 0; a < nbAttaquants; a++)
                ajouterCapteur("faux-" + a, type, wearables.get(a % wearables.size()), fauxIntervalMs);
        }
        // Epuisement : un wearable est inonde de requetes pour vider sa batterie
        if (actif("epuisement")) {
            for (int a = 0; a < nbAttaquants; a++)
                ajouterCapteur("epuiseur-" + a, "FLOODW", wearables.get(0), epuisementIntervalMs);
        }
    }

    private static void ajouterCapteur(String nom, String type, FogDevice passerelle, double intervalle) {
        Sensor capteur = new Sensor(nom, type, userId, appId, new DeterministicDistribution(intervalle));
        capteur.setGatewayDeviceId(passerelle.getId());
        capteur.setLatency(1.0);
        sensors.add(capteur);
        if (type.equals("ECG") && nom.startsWith("capteur-ecg")) capteursLegitimes.add(capteur);
        infoCapteurs.add(new String[]{nom, type, passerelle.getName(), String.valueOf(intervalle)});
    }

    private static FogDeviceSecurise creerNoeud(String nom, long mips, int ram, long upBw, long downBw, int niveau,
                                                double ratePerMips, double busyPower, double idlePower) {
        List<Pe> peList = new ArrayList<Pe>();
        peList.add(new Pe(0, new PeProvisionerOverbooking(mips)));

        int hostId = FogUtils.generateEntityId();
        long storage = 1000000;
        int bw = 10000;

        PowerHost host = new PowerHost(hostId, new RamProvisionerSimple(ram), new BwProvisionerOverbooking(bw),
                storage, peList, new StreamOperatorScheduler(peList), new FogLinearPowerModel(busyPower, idlePower));
        List<Host> hostList = new ArrayList<Host>();
        hostList.add(host);

        FogDeviceCharacteristics caracteristiques = new FogDeviceCharacteristics(
                "x86", "Linux", "Xen", host, 10.0, 3.0, 0.05, 0.001, 0.0);

        FogDeviceSecurise appareil = null;
        try {
            appareil = new FogDeviceSecurise(nom, caracteristiques, new AppModuleAllocationPolicy(hostList),
                    new LinkedList<Storage>(), 10, upBw, downBw, 0, ratePerMips);
        } catch (Exception e) {
            e.printStackTrace();
        }
        appareil.setLevel(niveau);
        appareil.mips = mips;
        appareil.busyPower = busyPower;
        appareil.idlePower = idlePower;
        mipsParNoeud.put(nom, mips);
        return appareil;
    }

    // ------------------------------------------------------------------
    // Application : modules, tuples, boucle mesuree
    // ------------------------------------------------------------------
    private static Application creerApplication(String id, int uid) {
        Application app = Application.createApplication(id, uid);

        app.addAppModule("collecte", 10);
        app.addAppModule("analyse_ecg", 10);
        app.addAppModule("stockage_dossier", 10);

        // Facteurs de surcout selon les defenses actives
        double fMi = 1.0, fOct = 1.0;
        if (actif("chiffrement")) { fMi += CHIFFR_SURCOUT_MI; fOct += CHIFFR_SURCOUT_OCTETS; }
        if (actif("auth"))        { fMi += AUTH_SURCOUT_MI;   fOct += AUTH_SURCOUT_OCTETS; }

        // source, destination, calcul (MI), taille (octets), type, sens, nature
        app.addAppEdge("ECG", "collecte", 3000 * fMi, 500 * fOct, "ECG", Tuple.UP, AppEdge.SENSOR);
        app.addAppEdge("collecte", "analyse_ecg", calculDonnees * fMi, 500 * fOct, "DONNEES", Tuple.UP, AppEdge.MODULE);
        app.addAppEdge("analyse_ecg", "stockage_dossier", 100, 1000 * fMi, 1000 * fOct, "RESULTAT", Tuple.UP, AppEdge.MODULE);
        app.addAppEdge("analyse_ecg", "collecte", 14 * fMi, 500 * fOct, "ALERTE", Tuple.DOWN, AppEdge.MODULE);
        app.addAppEdge("collecte", "ALARME", 1000 * fMi, 500 * fOct, "NOTIFICATION", Tuple.DOWN, AppEdge.ACTUATOR);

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
        List<AppLoop> boucles = new ArrayList<AppLoop>();
        boucles.add(boucle);
        app.setLoops(boucles);

        return app;
    }

    /** Tuples d'attaque : aucun mapping de sortie, ils ne font que consommer des ressources. */
    private static void ajouterAretesAttaque(Application app) {
        if (actif("ddos"))
            app.addAppEdge("FLOOD", "analyse_ecg", calculDonnees, 500, "FLOOD", Tuple.UP, AppEdge.SENSOR);
        if (actif("epuisement"))
            app.addAppEdge("FLOODW", "collecte", 3000, 500, "FLOODW", Tuple.UP, AppEdge.SENSOR);
        // Spoofing avec authentification : le faux tuple est rejete apres verification
        if (actif("spoofing") && actif("auth"))
            app.addAppEdge("ECG_FAUX", "collecte", AUTH_VERIF_MI, 500, "ECG_FAUX", Tuple.UP, AppEdge.SENSOR);
    }

    // ------------------------------------------------------------------
    // Export : resultats/resultats.csv et resultats/topologie_<scenario>.json
    // ------------------------------------------------------------------
    private static void exporterMesures() {
        try {
            Double latence = TimeKeeper.getInstance().getLoopIdToCurrentAverage().get(boucle.getLoopId());
            double latenceMoyenne = (latence == null) ? -1 : latence;

            double energie = 0, energieDetection = 0;
            int bloques = 0, perdus = 0, inspectes = 0, retardes = 0;
            for (FogDevice d : fogDevices) {
                energie += d.getEnergyConsumption();
                if (d instanceof FogDeviceSecurise) {
                    FogDeviceSecurise f = (FogDeviceSecurise) d;
                    energieDetection += f.energieDetection();
                    bloques += f.tuplesBloques;
                    perdus += f.tuplesPerdus;
                    inspectes += f.tuplesInspectes;
                    retardes += f.tuplesRetardes;
                }
            }
            energie += energieDetection;
            double coutCloud = cloud.getTotalCost();
            double usageReseau = NetworkUsageMonitor.getNetworkUsage() / Config.MAX_SIMULATION_TIME;

            File dossier = new File("resultats");
            dossier.mkdirs();
            File fichier = new File(dossier, "resultats.csv");
            boolean nouveau = !fichier.exists();

            PrintWriter pw = new PrintWriter(new FileWriter(fichier, true));
            if (nouveau) {
                pw.println("scenario;modes;patients;ecg_ms;calcul_donnees_MI;latence_ms;energie_J;cout_cloud;usage_reseau;tuples_bloques;tuples_perdus;tuples_inspectes;tuples_retardes");
            }
            pw.println(String.format(Locale.FRANCE, "%s;%s;%d;%.1f;%d;%.2f;%.2f;%.2f;%.2f;%d;%d;%d;%d",
                    nomScenario, String.join("+", modes), nbServices * nbPatientsParService, ecgIntervalMs,
                    calculDonnees, latenceMoyenne, energie, coutCloud, usageReseau, bloques, perdus, inspectes, retardes));
            pw.close();

            ecrireTopologie(new File(dossier, "topologie_" + nomScenario + ".json"),
                    latenceMoyenne, energie, coutCloud, usageReseau, bloques, perdus);

            System.out.println("===== MESURES [" + nomScenario + "] =====");
            System.out.println("Latence moyenne de la boucle (ms) : " + latenceMoyenne);
            System.out.println("Energie totale (J)                : " + energie);
            System.out.println("Cout cloud                        : " + coutCloud);
            System.out.println("Usage reseau                      : " + usageReseau);
            System.out.println("Tuples bloques / perdus / retardes : " + bloques + " / " + perdus + " / " + retardes);
            System.out.println("Ligne ajoutee dans " + fichier.getAbsolutePath());
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static void ecrireTopologie(File f, double lat, double en, double cout, double res,
                                        int bloques, int perdus) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"scenario\": \"").append(nomScenario).append("\",\n");
        sb.append("  \"modes\": [");
        int i = 0;
        for (String m : modes) sb.append(i++ > 0 ? ", " : "").append("\"").append(m).append("\"");
        sb.append("],\n");
        sb.append(String.format(Locale.US,
                "  \"mesures\": {\"latence_ms\": %.2f, \"energie_J\": %.2f, \"cout_cloud\": %.2f, \"usage_reseau\": %.2f, \"tuples_bloques\": %d, \"tuples_perdus\": %d},\n",
                lat, en, cout, res, bloques, perdus));

        Map<Integer, String> noms = new HashMap<Integer, String>();
        for (FogDevice d : fogDevices) noms.put(d.getId(), d.getName());

        sb.append("  \"appareils\": [\n");
        for (int k = 0; k < fogDevices.size(); k++) {
            FogDevice d = fogDevices.get(k);
            List<String> mods = (d instanceof FogDeviceSecurise)
                    ? ((FogDeviceSecurise) d).modulesPlaces() : new ArrayList<String>();
            String parent = noms.containsKey(d.getParentId()) ? noms.get(d.getParentId()) : null;
            int b = 0, p = 0, r = 0;
            if (d instanceof FogDeviceSecurise) {
                FogDeviceSecurise fs = (FogDeviceSecurise) d;
                b = fs.tuplesBloques; p = fs.tuplesPerdus; r = fs.tuplesRecus;
            }
            sb.append(String.format(Locale.US,
                    "    {\"nom\": \"%s\", \"niveau\": %d, \"mips\": %d, \"parent\": %s, \"latence_lien_ms\": %.1f, \"energie_J\": %.2f, \"modules\": %s, \"tuples_recus\": %d, \"tuples_bloques\": %d, \"tuples_perdus\": %d}%s\n",
                    d.getName(), d.getLevel(), mipsParNoeud.get(d.getName()),
                    parent == null ? "null" : "\"" + parent + "\"",
                    latenceParNoeud.containsKey(d.getName()) ? latenceParNoeud.get(d.getName()) : 0.0,
                    d.getEnergyConsumption(), json(mods), r, b, p, k < fogDevices.size() - 1 ? "," : ""));
        }
        sb.append("  ],\n  \"capteurs\": [\n");
        for (int k = 0; k < infoCapteurs.size(); k++) {
            String[] c = infoCapteurs.get(k);
            boolean malveillant = !c[1].equals("ECG");
            sb.append(String.format(Locale.US,
                    "    {\"nom\": \"%s\", \"type\": \"%s\", \"appareil\": \"%s\", \"intervalle_ms\": %s, \"malveillant\": %b}%s\n",
                    c[0], c[1], c[2], c[3], malveillant, k < infoCapteurs.size() - 1 ? "," : ""));
        }
        sb.append("  ]\n}\n");
        PrintWriter pw = new PrintWriter(new FileWriter(f));
        pw.print(sb);
        pw.close();
    }

    private static String json(List<String> l) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < l.size(); i++) sb.append(i > 0 ? ", " : "").append("\"").append(l.get(i)).append("\"");
        return sb.append("]").toString();
    }
}
