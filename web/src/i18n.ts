import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import LanguageDetector from 'i18next-browser-languagedetector';

import en from './locales/en.json';
import bn from './locales/bn.json';

/**
 * i18n configuration for proxy-manager
 * Supports English and Bangla
 */
i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
    resources: {
      en: {
        translation: en
      },
      bn: {
        translation: bn
      }
    },
    fallbackLng: 'en',
    supportedLngs: ['en', 'bn'],
    // Browser languages such as bn-BD or en-US map to bn / en.
    nonExplicitSupportedLngs: true,
    load: 'languageOnly',
    
    // Language detection configuration
    detection: {
      order: ['localStorage', 'navigator'],
      caches: ['localStorage'],
      lookupLocalStorage: 'i18nextLng',
    },
    
    // Disable debug in production
    debug: false,
    
    interpolation: {
      escapeValue: false // React already escapes values
    },
    
    // React specific options
    react: {
      useSuspense: false
    }
  });

// Keep <html lang> in sync so browsers and screen readers use the right language.
const syncHtmlLang = () => {
  document.documentElement.lang = i18n.resolvedLanguage ?? 'en';
};
i18n.on('languageChanged', syncHtmlLang);
syncHtmlLang();

export default i18n;
