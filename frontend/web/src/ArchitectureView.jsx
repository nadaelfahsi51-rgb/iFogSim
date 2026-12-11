import React from "react";
import { motion } from "framer-motion";
import {
    Server, Cloud, Bell, ShieldCheck,
    Activity, Database, Cpu, User, Radio, ArrowDown, CheckCircle2, ArrowRight
} from "lucide-react";
import "./ArchitectureView.css";

export default function ArchitectureView() {
    return (
        <div className="archi">
            <header className="archi-head">
                <h2>Architecture & Parcours de la donnée</h2>
                <p>De la captation chez le patient jusqu'à l'alerte, en passant par le Fog et le Cloud.</p>
            </header>

            {/* ========================================================
          1. SCHÉMA DE L'ARCHITECTURE PHYSIQUE
          ======================================================== */}
            <section className="archi-diagram-box">
                <div className="archi-diagram-header">
                    <h3>Infrastructure, flux physiques et modules</h3>
                    <span className="badge">iFogSim / ModulePlacementEdgewards</span>
                </div>

                <div className="archi-tree">
                    {/* --- CLOUD --- */}
                    <div className="tree-level">
                        <div className="node-card cloud-node">
                            <div className="node-title"><Cloud size={18} /> Cloud</div>
                            <div className="node-specs">44800 MIPS · Latence 100 ms</div>
                            <div className="node-modules">
                                <span className="mod-tag"><Database size={12}/> stockage_dossier</span>
                            </div>
                        </div>
                    </div>

                    {/* FLUX : Données montent, Alerte descend */}
                    <div className="data-flow vertical">
                        <span className="flow-label">RESULTAT (Montée)</span>
                        <div className="flow-line up"><motion.div animate={{ y: [-10, 10] }} transition={{ repeat: Infinity, duration: 1.5 }} className="pkt blue" /></div>

                        <div className="flow-line down"><motion.div animate={{ y: [10, -10] }} transition={{ repeat: Infinity, duration: 1.5 }} className="pkt red" /></div>
                        <span className="flow-label">Alerte (Descente)</span>
                    </div>

                    {/* --- HÔPITAL --- */}
                    <div className="tree-level">
                        <div className="node-card fog-node">
                            <div className="node-title"><Server size={18} /> Serveur Hôpital (Fog)</div>
                            <div className="node-specs">20000 MIPS · Latence 4 ms</div>
                            <div className="node-modules">
                                <span className="mod-tag empty">(Reçoit analyse_ecg si saturé)</span>
                            </div>
                        </div>
                    </div>

                    <div className="data-flow vertical">
                        <div className="flow-line up"><motion.div animate={{ y: [-10, 10] }} transition={{ repeat: Infinity, duration: 1 }} className="pkt blue" /></div>
                        <div className="flow-line down"><motion.div animate={{ y: [10, -10] }} transition={{ repeat: Infinity, duration: 1 }} className="pkt red" /></div>
                    </div>

                    {/* --- PASSERELLES & PATIENTS --- */}
                    <div className="tree-level-row">

                        {/* Service 0 */}
                        <div className="service-group">
                            <div className="node-card fog-node">
                                <div className="node-title"><Server size={18} /> Passerelle service-0</div>
                                <div className="node-specs">10000 MIPS · Latence 2 ms</div>
                                <div className="node-modules">
                                    <span className="mod-tag"><Cpu size={12}/> collecte</span>
                                    <span className="mod-tag"><Activity size={12}/> analyse_ecg</span>
                                </div>
                            </div>

                            <div className="data-flow vertical short">
                                <div className="flow-line up"><motion.div animate={{ y: [-5, 5] }} transition={{ repeat: Infinity, duration: 0.8 }} className="pkt blue" /></div>
                                <div className="flow-line down"><motion.div animate={{ y: [5, -5] }} transition={{ repeat: Infinity, duration: 0.8 }} className="pkt red" /></div>
                            </div>

                            {/* LE PATIENT ET SON BRACELET */}
                            <div className="patient-node">
                                <div className="human">
                                    <div className="head" />
                                    <div className="torso" />
                                    <div className="arm">
                                        <motion.div animate={{ boxShadow: ["0 0 0px #fb4b5c", "0 0 15px #fb4b5c", "0 0 0px #fb4b5c"] }} transition={{ duration: 1.5, repeat: Infinity }} className="bracelet">
                                            <Activity size={12} color="#fff" />
                                        </motion.div>
                                    </div>
                                    {/* Alerte visuelle */}
                                    <motion.div animate={{ scale: [1, 1.2, 1], opacity: [0.7, 1, 0.7] }} transition={{ duration: 1, repeat: Infinity }} className="alert-icon">
                                        <Bell size={16} color="#fff" />
                                    </motion.div>
                                </div>
                                <span className="patient-lbl">Patient 1</span>
                            </div>
                        </div>

                        {/* Service 1 */}
                        <div className="service-group">
                            <div className="node-card fog-node">
                                <div className="node-title"><Server size={18} /> Passerelle service-1</div>
                                <div className="node-specs">10000 MIPS · Latence 2 ms</div>
                                <div className="node-modules">
                                    <span className="mod-tag"><Cpu size={12}/> collecte</span>
                                    <span className="mod-tag"><Activity size={12}/> analyse_ecg</span>
                                </div>
                            </div>

                            <div className="data-flow vertical short">
                                <div className="flow-line up"><motion.div animate={{ y: [-5, 5] }} transition={{ repeat: Infinity, duration: 0.8 }} className="pkt blue" /></div>
                                <div className="flow-line down"><motion.div animate={{ y: [5, -5] }} transition={{ repeat: Infinity, duration: 0.8 }} className="pkt red" /></div>
                            </div>

                            <div className="patient-node">
                                <div className="human">
                                    <div className="head" />
                                    <div className="torso" />
                                    <div className="arm">
                                        <motion.div animate={{ boxShadow: ["0 0 0px #fb4b5c", "0 0 15px #fb4b5c", "0 0 0px #fb4b5c"] }} transition={{ duration: 1.5, repeat: Infinity, delay: 0.5 }} className="bracelet">
                                            <Activity size={12} color="#fff" />
                                        </motion.div>
                                    </div>
                                    <motion.div animate={{ scale: [1, 1.2, 1], opacity: [0.7, 1, 0.7] }} transition={{ duration: 1, repeat: Infinity, delay: 0.5 }} className="alert-icon">
                                        <Bell size={16} color="#fff" />
                                    </motion.div>
                                </div>
                                <span className="patient-lbl">Patient 2</span>
                            </div>
                        </div>

                    </div>
                </div>
            </section>

            {/* ========================================================
          2. LE VOYAGE DE LA DONNÉE (ÉTAPES)
          ======================================================== */}
            <section className="archi-flow-box">
                <h3>Le voyage détaillé d'un échantillon ECG</h3>
                <div className="flow-steps">
                    <div className="flow-step">
                        <div className="step-num">1</div>
                        <div className="step-content">
                            <b>Captation</b>
                            <p>Le capteur mesure le cœur et envoie un tuple <code>ECG</code> (500 o) au bracelet.</p>
                        </div>
                    </div>
                    <ArrowRight className="step-arrow" size={20} />

                    <div className="flow-step">
                        <div className="step-num">2</div>
                        <div className="step-content">
                            <b>Collecte (Fog)</b>
                            <p>Le module <code>collecte</code> (sur la passerelle) reçoit l'ECG et produit un tuple <code>DONNEES</code>.</p>
                        </div>
                    </div>
                    <ArrowRight className="step-arrow" size={20} />

                    <div className="flow-step">
                        <div className="step-num">3</div>
                        <div className="step-content">
                            <b>Analyse (Fog)</b>
                            <p>Le module <code>analyse_ecg</code> traite les données. <i>Si la passerelle sature, il migre à l'hôpital.</i></p>
                        </div>
                    </div>
                    <ArrowRight className="step-arrow" size={20} />

                    <div className="flow-step">
                        <div className="step-num">4</div>
                        <div className="step-content">
                            <b>Alerte (Retour)</b>
                            <p>Une <code>ALERTE</code> (14 MI) redescend vers le bracelet. La notification s'affiche, l'alarme sonne.</p>
                        </div>
                    </div>
                    <ArrowRight className="step-arrow" size={20} />

                    <div className="flow-step">
                        <div className="step-num">5</div>
                        <div className="step-content">
                            <b>Archivage (Cloud)</b>
                            <p>En parallèle, un tuple <code>RESULTAT</code> monte au cloud pour être stocké.</p>
                        </div>
                    </div>
                </div>
            </section>

            {/* ========================================================
          3. POURQUOI LE FOG ET PAS LE CLOUD ?
          ======================================================== */}
            <section className="archi-why-box">
                <div className="why-header">
                    <ShieldCheck size={24} color="var(--blu)" />
                    <h3>Pourquoi avoir choisi le Fog Computing et pas seulement le Cloud ?</h3>
                </div>

                <div className="why-grid">
                    <div className="why-card bad">
                        <h4>❌ Le problème du Cloud seul</h4>
                        <ul>
                            <li><b>Latence élevée (100 ms) :</b> Le trajet aller-retour vers un datacenter lointain prend du temps. Pour une alerte cardiaque, c'est critique.</li>
                            <li><b>Goulot d'étranglement :</b> Si tous les hôpitaux envoient toutes leurs données au cloud, le réseau sature.</li>
                            <li><b>Dépendance réseau :</b> Si la connexion de l'hôpital coupe, l'analyse s'arrête.</li>
                        </ul>
                    </div>

                    <div className="why-card good">
                        <h4>✅ La solution Fog Computing</h4>
                        <ul>
                            <li><b>Latence ultra-faible (~32 ms) :</b> L'analyse se fait sur la passerelle, au plus près du patient. L'alerte sonne quasi instantanément.</li>
                            <li><b>Déchargement du réseau :</b> Seuls les résultats archivés montent au cloud. Les données brutes restent en local.</li>
                            <li><b>Résilience :</b> Même sans internet, la passerelle peut analyser et déclencher l'alarme.</li>
                        </ul>
                    </div>
                </div>

                <div className="why-conclusion">
                    <CheckCircle2 size={18} color="var(--grn)" />
                    <span><b>Le compromis parfait :</b> Le Fog gère l'urgence (vite, près du patient), le Cloud gère l'archivage massif et l'historique médical.</span>
                </div>
            </section>
        </div>
    );
}