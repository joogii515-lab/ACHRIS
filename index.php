<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>Portal Sistem - Kopi Asli Indonesia</title>
    <link rel="icon" type="image/png" href="uploads/LOGO%20KAI%20-%20OK-01%20(1).png">
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Nunito:wght@700;800;900&display=swap" rel="stylesheet">
    <style>
        body { opacity: 1; transition: opacity 0.4s ease-in-out; overflow-x: hidden; background-color: #7f1d1d; }
        body.page-exit { opacity: 0 !important; }
        #red-curtain { transition: transform 0.9s cubic-bezier(0.7, 0, 0.3, 1), border-radius 0.9s cubic-bezier(0.7, 0, 0.3, 1); }
        .curtain-up { transform: translateY(-100%); border-bottom-left-radius: 50%; border-bottom-right-radius: 50%; }
        @keyframes loadBar { 0% { width: 0%; } 100% { width: 100%; } }
        .animate-load-bar { animation: loadBar 1.2s cubic-bezier(0.4, 0, 0.2, 1) forwards; }
        #main-wrapper { transition: opacity 0.4s ease-in-out, transform 0.4s ease-in-out; }
        #main-wrapper.card-exit { opacity: 0; transform: translateY(20px); }
    </style>
</head>
<body class="relative min-h-screen flex flex-col items-center justify-center p-4 font-sans z-0">
    <div class="fixed inset-0 z-[-2] opacity-100" style="background-image: url('uploads/pattern merah-1.png'); background-size: cover; background-position: center; background-color: #7f1d1d; background-blend-mode: multiply;"></div>
    <div id="red-curtain" class="fixed inset-0 z-[-1] shadow-2xl" style="background-image: url('uploads/pattern merah-1.png'); background-size: cover; background-position: center; background-color: #ef4444; background-blend-mode: multiply;"></div>

    <div id="main-wrapper" class="max-w-6xl w-full mt-auto relative z-10">
        <div class="relative p-8 md:p-12 rounded-[2.5rem]">
            <div id="card-bg" class="absolute inset-0 bg-white/95 backdrop-blur-md rounded-[2.5rem] shadow-2xl border border-white opacity-0 transition-opacity duration-1000 ease-in-out"></div>

            <div class="relative z-20 flex flex-col items-center mb-10 text-center">
                <div class="relative w-full h-[2rem] md:h-[2.5rem] mb-2 flex items-center justify-center">
                    <p id="text-welcome" class="absolute text-white/90 font-bold tracking-tight text-xl md:text-2xl transition-all duration-1000 ease-in-out opacity-0 translate-y-4" style="font-family: 'Nunito', sans-serif;">Pusat Integrasi Data</p>
                    <h1 id="text-portal" class="absolute text-xl md:text-2xl font-bold text-slate-800 tracking-tight opacity-0 translate-y-4 transition-all duration-1000 ease-in-out" style="font-family: 'Nunito', sans-serif;">Portal Manajemen Terpadu</h1>
                </div>

                <div class="w-full mb-6 sm:mb-8 relative flex flex-col items-center">
                    <span id="text-kai" class="block uppercase font-black text-white text-4xl sm:text-5xl md:text-6xl tracking-tight drop-shadow-lg transition-all duration-1000 ease-in-out" style="font-family: 'Nunito', sans-serif;">Kopi Asli Indonesia</span>
                    <div id="loading-bar" class="absolute -bottom-8 w-32 h-1 bg-black/20 rounded-full overflow-hidden transition-opacity duration-500">
                        <div class="h-full bg-white rounded-full animate-load-bar"></div>
                    </div>
                </div>
                <p id="text-desc" class="text-slate-500 max-w-lg text-sm sm:text-base md:text-lg font-medium opacity-0 translate-y-4 transition-all duration-1000 ease-in-out delay-100">Pilih modul sistem untuk melihat analisis dan operasional perusahaan.</p>
            </div>

            <div id="menu-grid" class="relative z-20 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 opacity-0 translate-y-8 pointer-events-none transition-all duration-1000 ease-in-out delay-200 justify-center">
                <a href="dashboard.php" class="block bg-slate-50 p-6 sm:p-8 rounded-3xl border-2 border-slate-100 hover:border-blue-500 hover:bg-blue-50/50 hover:shadow-lg transition-all group text-center">
                  <div class="text-6xl mb-5 group-hover:-translate-y-2 transition-transform duration-300">📊</div>
                  <h2 class="text-xl font-bold text-slate-800 mb-2">Dashboard Analisis</h2>
                  <p class="text-slate-500 text-xs sm:text-sm leading-relaxed">Pusat pemantauan data Keuangan (Sales) & Operasional (Fulfillment).</p>
                  <div class="mt-6 flex items-center justify-center text-blue-600 font-bold text-xs sm:text-sm">
                       Buka Dashboard <span class="ml-2 group-hover:translate-x-2 transition-transform">→</span>
                  </div>
                </a>

                <a href="pricelist.php" class="block bg-slate-50 p-6 sm:p-8 rounded-3xl border-2 border-slate-100 hover:border-purple-500 hover:bg-purple-50/50 hover:shadow-lg transition-all group text-center">
                    <div class="text-6xl mb-5 group-hover:-translate-y-2 transition-transform duration-300">🏷️</div>
                    <h2 class="text-xl font-bold text-slate-800 mb-2">Database Pricelist</h2>
                    <p class="text-slate-500 text-xs sm:text-sm leading-relaxed">Daftar harga jual per pelanggan. (Exclude & Include PPN)</p>
                    <div class="mt-6 flex items-center justify-center text-purple-600 font-bold text-xs sm:text-sm">Cek Pricelist <span class="ml-2 group-hover:translate-x-2 transition-transform">→</span></div>
                </a>

                <a href="tracking.php" class="block bg-slate-50 p-6 sm:p-8 rounded-3xl border-2 border-slate-100 hover:border-orange-500 hover:bg-orange-50/50 hover:shadow-lg transition-all group text-center">
                    <div class="text-6xl mb-5 group-hover:-translate-y-2 transition-transform duration-300">📦</div>
                    <h2 class="text-xl font-bold text-slate-800 mb-2">Pemantauan Pesanan</h2>
                    <p class="text-slate-500 text-xs sm:text-sm leading-relaxed">Akses data status pengiriman dan riwayat resi secara real-time.</p>
                    <div class="mt-6 flex items-center justify-center text-orange-600 font-bold text-xs sm:text-sm">Pantau Internal <span class="ml-2 group-hover:translate-x-2 transition-transform">→</span></div>
                </a>

                <a href="kurir.php" class="block bg-slate-50 p-6 sm:p-8 rounded-3xl border-2 border-slate-100 hover:border-red-500 hover:bg-red-50/50 hover:shadow-lg transition-all group text-center">
                    <div class="text-6xl mb-5 group-hover:-translate-y-2 transition-transform duration-300">🚚</div>
                    <h2 class="text-xl font-bold text-slate-800 mb-2">Operasional Kurir</h2>
                    <p class="text-slate-500 text-xs sm:text-sm leading-relaxed">Modul pelaksana lapangan untuk update status pengiriman.</p>
                    <div class="mt-6 flex items-center justify-center text-red-600 font-bold text-xs sm:text-sm">Akses Kurir <span class="ml-2 group-hover:translate-x-2 transition-transform">→</span></div>
                </a>

                <a href="cek.php" class="block bg-slate-50 p-6 sm:p-8 rounded-3xl border-2 border-slate-100 hover:border-sky-500 hover:bg-sky-50/50 hover:shadow-lg transition-all group text-center">
                    <div class="text-6xl mb-5 group-hover:-translate-y-2 transition-transform duration-300">🔍</div>
                    <h2 class="text-xl font-bold text-slate-800 mb-2">Cek Resi Pelanggan</h2>
                    <p class="text-slate-500 text-xs sm:text-sm leading-relaxed">Portal khusus untuk pelanggan melacak pesanan (SO) mereka.</p>
                    <div class="mt-6 flex items-center justify-center text-sky-600 font-bold text-xs sm:text-sm">Lacak Publik <span class="ml-2 group-hover:translate-x-2 transition-transform">→</span></div>
                </a>
            </div>
        </div>
    </div>

    <footer id="main-footer" class="mt-auto pt-8 pb-4 text-center opacity-0 transition-opacity duration-1000 relative z-10">
        <p class="text-[10px] font-black text-white/50 tracking-[0.2em] uppercase">© <?= date('Y') ?> Kopi Asli Indonesia. Hak Cipta Dilindungi.</p>
    </footer>

    <script>
        window.addEventListener('load', () => {
            setTimeout(() => {
                const tw = document.getElementById('text-welcome');
                tw.classList.remove('opacity-0', 'translate-y-4'); tw.classList.add('opacity-100', 'translate-y-0');
            }, 100);

            setTimeout(() => {
                document.getElementById('red-curtain').classList.add('curtain-up');
                document.getElementById('loading-bar').classList.add('opacity-0');
                document.getElementById('card-bg').classList.remove('opacity-0'); document.getElementById('card-bg').classList.add('opacity-100');

                const tw = document.getElementById('text-welcome');
                tw.classList.remove('opacity-100', 'translate-y-0'); tw.classList.add('opacity-0', '-translate-y-4');
                
                const tp = document.getElementById('text-portal');
                tp.classList.remove('opacity-0', 'translate-y-4'); tp.classList.add('opacity-100', 'translate-y-0');

                const tkai = document.getElementById('text-kai');
                tkai.classList.remove('text-white', 'drop-shadow-lg'); tkai.classList.add('text-[#CE181E]', 'drop-shadow-sm');

                const td = document.getElementById('text-desc');
                td.classList.remove('opacity-0', 'translate-y-4'); td.classList.add('opacity-100', 'translate-y-0');

                const mg = document.getElementById('menu-grid');
                mg.classList.remove('opacity-0', 'translate-y-8', 'pointer-events-none'); mg.classList.add('opacity-100', 'translate-y-0');

                document.getElementById('main-footer').classList.remove('opacity-0'); document.getElementById('main-footer').classList.add('opacity-100');
            }, 1500);
        });

        document.querySelectorAll('a[href]').forEach(link => {
            link.addEventListener('click', function(e) {
                if(this.hostname === window.location.hostname && !this.target && !this.hasAttribute('download')) {
                    e.preventDefault();
                    const targetUrl = this.href;
                    document.getElementById('main-wrapper').classList.add('card-exit');
                    setTimeout(() => { document.body.classList.add('page-exit'); }, 150);
                    setTimeout(() => { window.location.href = targetUrl; }, 550);
                }
            });
        });
    </script>
</body>
</html>