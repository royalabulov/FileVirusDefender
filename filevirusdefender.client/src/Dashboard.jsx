import { useState } from 'react';

function Dashboard() {
    const [file, setFile] = useState(null);
    const [loading, setLoading] = useState(false);
    const [scanResult, setScanResult] = useState(null);
    const [showDetails, setShowDetails] = useState(false); 
    const [stats, setStats] = useState({ total: 0, clean: 0, suspicious: 0, threat: 0 });


    const getFileIcon = (fileName) => {
        const ext = fileName?.split('.').pop().toLowerCase();
        switch (ext) {
            case 'pdf': return { icon: '📄', color: 'text-red-400 bg-red-500/10' };
            case 'exe': case 'bat': return { icon: '⚙️', color: 'text-orange-400 bg-orange-500/10' };
            case 'zip': case 'rar': case '7z': return { icon: '📦', color: 'text-yellow-400 bg-yellow-500/10' };
            case 'doc': case 'docx': return { icon: '📘', color: 'text-blue-400 bg-blue-500/10' };
            default: return { icon: '📁', color: 'text-gray-400 bg-gray-500/10' };
        }
    };

    const handleFileChange = (e) => {
        if (e.target.files[0]) setFile(e.target.files[0]);
    };

    const handleUpload = async () => {
        if (!file) return;
        setLoading(true);
        setScanResult(null);
        setShowDetails(false);

        const formData = new FormData();
        formData.append('file', file);

        try {
            const response = await fetch('https://localhost:7038/api/scan/upload', {
                method: 'POST',
                body: formData,
            });

            if (!response.ok) throw new Error('Şəbəkə xətası');

            const data = await response.json();
            setScanResult(data);

            // Statistikanı yeniləyirik
            setStats(prev => {
                if (data.finalStatus === 'Dangerous' || data.isThreat) {
                    return { ...prev, total: prev.total + 1, threat: prev.threat + 1 };
                } else if (data.finalStatus === 'Suspicious') {
                    return { ...prev, total: prev.total + 1, suspicious: prev.suspicious + 1 };
                } else {
                    return { ...prev, total: prev.total + 1, clean: prev.clean + 1 };
                }
            });

        } catch (error) {
            alert('Skan zamanı xəta baş verdi: ' + error.message);
        } finally {
            setLoading(false);
        }
    };

    const fileInfo = getFileIcon(file?.name || scanResult?.fileName);

    // Statusa görə rəng sxemləri (Yaxşılaşdırılmış rəng zənginliyi)
    const getStatusBadge = (result) => {
        // 1. Əgər backend təhlükəli deyibsə -> TƏHLÜKƏLİ (Qırmızı)
        if (result?.finalStatus === 'Dangerous' || result?.isThreat) {
            return { text: 'TƏHLÜKƏLİ', border: 'border-red-500/30', bg: 'bg-red-500/10', textClr: 'text-red-400' };
        }

        // 2. Əgər backend şübhəli deyibsə -> ŞÜBHƏLİ (Narıncı)
        if (result?.finalStatus === 'Suspicious' || result?.virusTotalResult?.includes('🚨')) {
            return { text: 'ŞÜBHƏLİ', border: 'border-orange-500/30', bg: 'bg-orange-500/10', textClr: 'text-orange-400' };
        }

        // 3. Antiviruslar təmiz deyibsə, .exe olsa belə -> TƏMİZ (Yaşıl)
        return { text: 'TƏMİZ', border: 'border-emerald-500/30', bg: 'bg-emerald-500/10', textClr: 'text-emerald-400' };
    };

    const badge = getStatusBadge(scanResult);

    return (
        <div className="max-w-5xl mx-auto px-4 py-8 md:py-12">
            {/* Header */}
            <div className="flex items-center space-x-4 mb-10">
                <div className="p-3 bg-red-600/20 text-red-500 rounded-xl text-3xl shadow-lg shadow-red-600/5">🛡️</div>
                <div>
                    <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-white">File Virus Defender</h1>
                    <p className="text-sm text-gray-400 mt-0.5">Multi-Engine Core • Real-time Threat Intelligence</p>
                </div>
            </div>

            {/* Stats Grid - Mobile Friendly */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
                {[
                    { title: 'Yoxlanılan', val: stats.total, color: 'text-blue-400 border-blue-500/10 bg-blue-500/5' },
                    { title: 'Təmiz', val: stats.clean, color: 'text-emerald-400 border-emerald-500/10 bg-emerald-500/5' },
                    { title: 'Şübhəli', val: stats.suspicious, color: 'text-orange-400 border-orange-500/10 bg-orange-500/5' },
                    { title: 'Təhlükəli', val: stats.threat, color: 'text-red-400 border-red-500/10 bg-red-500/5' },
                ].map((s, idx) => (
                    <div key={idx} className={`p-5 rounded-xl border ${s.color} backdrop-blur-md transition-all duration-300`}>
                        <p className="text-xs font-semibold uppercase tracking-wider opacity-60">{s.title}</p>
                        <p className="text-3xl font-bold mt-2">{s.val}</p>
                    </div>
                ))}
            </div>

            {/* Upload Zone */}
            <div className="bg-[#1a1a1a] border border-gray-800 rounded-2xl p-6 md:p-10 text-center relative overflow-hidden transition-all duration-300 hover:border-gray-700 shadow-xl">
                <input type="file" onChange={handleFileChange} className="hidden" id="fileInput" disabled={loading} />
                <label htmlFor="fileInput" className="cursor-pointer block group">
                    <div className="w-16 h-16 mx-auto mb-4 bg-gray-800/50 text-gray-400 group-hover:text-white rounded-full flex items-center justify-center text-2xl transition-all duration-300 group-hover:scale-110">
                        {file ? fileInfo.icon : '☁️'}
                    </div>
                    <p className="text-base font-medium text-gray-200 group-hover:text-white">
                        {file ? file.name : 'Skan etmək üçün faylı bura atın və ya seçin'}
                    </p>
                    <p className="text-xs text-gray-500 mt-2">Bütün formatlar dəstəklənir (ClamAV 25 MB-a qədər yoxlayır)</p>
                </label>

                {file && !loading && (
                    <button onClick={handleUpload} className="mt-6 px-6 py-2.5 bg-red-600 hover:bg-red-500 text-white font-semibold rounded-xl text-sm shadow-lg shadow-red-600/20 transition-all duration-300 active:scale-95">
                        ⚡ Analiz Et
                    </button>
                )}

                {/* LOADING ANIMATION */}
                {loading && (
                    <div className="absolute inset-0 bg-[#1a1a1a]/95 flex flex-col items-center justify-center space-y-4 backdrop-blur-sm animate-fade-in">
                        <div className="w-12 h-12 border-4 border-red-500 border-t-transparent rounded-full animate-spin"></div>
                        <p className="text-sm font-semibold text-gray-300 tracking-wide animate-pulse">Fayl analiz olunur, zəhmət olmasa gözləyin...</p>
                    </div>
                )}
            </div>

            {/* CLEAN & PREMIUM RESULT CARD */}
            {scanResult && (
                <div className={`mt-8 border ${badge.border} ${badge.bg} rounded-2xl p-6 md:p-8 shadow-xl animate-fade-in`}>
                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-5 border-b border-white/5">
                        <div className="flex items-center space-x-4">
                            <div className={`w-14 h-14 rounded-xl flex items-center justify-center text-2xl ${fileInfo.color}`}>
                                {fileInfo.icon}
                            </div>
                            <div>
                                <h3 className="text-lg font-bold text-white max-w-md truncate">{scanResult.fileName}</h3>
                                <p className="text-xs text-gray-400 mt-1 truncate max-w-xs md:max-w-md">Format: {scanResult.mimeType || 'Bilinmir'}</p>
                            </div>
                        </div>
                        <div className={`px-4 py-2 rounded-xl text-xs font-black tracking-widest border border-current self-start md:self-auto ${badge.textClr}`}>
                            {badge.text}
                        </div>
                    </div>

                    {/* AI / Global Verdict - Clean Text */}
                    <div className="mt-5 space-y-3">
                        <p className="text-sm text-gray-300 leading-relaxed">
                            <span className="font-bold text-white block mb-1">📋 Yekun Rəy:</span>
                            {scanResult.aiRiskAssessment} {/* <--- Tam olaraq bu sətir! Səndə köhnə kodda .globalVerdict yazılmışdısa, belə dəyişirsən */}
                        </p>
                        {scanResult.aiAnalysis && (
                            <p className="text-sm text-gray-400 bg-black/20 p-4 rounded-xl border border-white/5 leading-relaxed">
                                <span className="font-bold text-gray-200 block mb-1">🤖 AI Riski Analizi:</span>
                                {scanResult.aiAnalysis}
                            </p>
                        )}
                    </div>

                    {/* ADVANCED DETAILS SECTION (GİZLİ BÖLMƏ) */}
                    <div className="mt-6 pt-4 border-t border-white/5">
                        <button onClick={() => setShowDetails(!showDetails)} className="text-xs font-semibold text-gray-400 hover:text-white flex items-center space-x-1 transition-colors">
                            <span>{showDetails ? '🔽 Texniki detalları gizlə' : '▶️ Texniki detalları göstər (Mühərriklər)'}</span>
                        </button>

                        {showDetails && (
                            <div className="mt-4 grid gap-3 bg-black/40 p-4 rounded-xl border border-white/5 text-xs text-gray-400 animate-slide-down">
                                <div className="flex justify-between py-1 border-b border-white/5">
                                    <span>ClamAV Yerli Motor:</span>
                                    <span className={scanResult.clamAvResult?.includes('Təmiz') ? 'text-emerald-400 font-medium' : 'text-red-400'}>
                                        {scanResult.clamAvResult || 'Skan edilmədi'}
                                    </span>
                                </div>
                                <div className="flex justify-between py-1 border-b border-white/5">
                                    <span>VirusTotal Cloud (70+ Antivirus):</span>
                                    <span className={scanResult.virusTotalResult?.includes('🚨') ? 'text-red-400 font-bold' : scanResult.virusTotalResult?.startsWith('Təmiz') ? 'text-emerald-400' : 'text-gray-400'}>
                                        {scanResult.virusTotalResult || 'Aktiv deyil'}
                                    </span>
                                </div>
                                <div className="flex justify-between py-1">
                                    <span>Magic Bytes:</span>
                                    <span className="text-blue-400 font-mono">{scanResult.magicBytesStatus || 'Yoxdur'}</span>
                                </div>
                            </div>
                        )}
                    </div>
                </div>
            )}
        </div>
    );
}

export default Dashboard;