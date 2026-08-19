/** @type {import('tailwindcss').Config} */
export default {
    content: [
        "./index.html",
        "./src/**/*.{js,ts,jsx,tsx}", // Bu sətir Tailwind-ə 'src' daxilindəki bütün React kodlarını oxumağı tapşırır
    ],
    theme: {
        extend: {}, // Bura gələcəkdə özəl rənglər və ya şriftlər əlavə edə bilərik
    },
    plugins: [],
}